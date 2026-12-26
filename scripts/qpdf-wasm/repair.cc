// The whole native surface of `/repair`: read a damaged PDF from memory with qpdf, refuse what must not be rewritten,
// write a clean copy. Called once per worker (bin/eid-repair.worker.js). src/repair.ts checks the result again.
//
// Rule: a copy is written only when nothing visible can have been lost or swapped. qpdf is a best-effort tool: it drops
// pages, empties streams and picks between revisions with at most a warning. So the structure is checked here, and every
// warning that is not on the `benign` list is a refusal. The list belongs to the pinned qpdf version: review it on upgrade.
#include <qpdf/Buffer.hh>
#include <qpdf/Constants.h>
#include <qpdf/Pipeline.hh>
#include <qpdf/Pl_Discard.hh>
#include <qpdf/QPDF.hh>
#include <qpdf/QPDFExc.hh>
#include <qpdf/QPDFObjectHandle.hh>
#include <qpdf/QPDFWriter.hh>
#include <zlib.h>

#include <cstring>
#include <exception>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    // Keep in step with bin/eid-repair.worker.js.
    enum Status {
        st_ok = 0,
        st_failed = 1,
        st_encrypted = 2,
        st_signed = 3,
        st_undecided = 4,
        st_too_large = 5,
        st_lost = 6,
        st_revision = 7
    };

    size_t constexpr max_messages = 20;
    int constexpr max_depth = 500; // qpdf's parser stops at 499

    std::string output;
    std::string message;
    int pages = 0;
    int warnings = 0;

    // Collects the output up to a limit. It never throws: qpdf turns an exception raised while it copies a stream into
    // a warning, which would leave a silently damaged file.
    class Capped: public Pipeline
    {
      public:
        explicit Capped(size_t limit) :
            Pipeline("output", nullptr),
            limit(limit)
        {
        }
        void
        write(unsigned char const* data, size_t len) override
        {
            if (exceeded || len > limit - output.size()) {
                exceeded = true;
                return;
            }
            output.append(reinterpret_cast<char const*>(data), len);
        }
        void
        finish() override
        {
        }
        bool exceeded{false};

      private:
        size_t limit;
    };

    // Signature evidence in one object and its direct children (indirect ones are visited on their own).
    Status
    inspect(QPDFObjectHandle oh, int depth)
    {
        if (depth > max_depth) {
            return st_undecided;
        }
        if (depth > 0 && oh.isIndirect()) {
            return st_ok;
        }
        Status result = st_ok;
        auto merge = [&result](Status s) {
            if (s == st_signed || result == st_ok) {
                result = s;
            }
        };
        if (oh.isStream()) {
            oh = oh.getDict();
        }
        if (oh.isDictionary()) {
            auto type = oh.getKey("/Type");
            if (oh.hasKey("/ByteRange") || oh.hasKey("/Perms") || type.isNameAndEquals("/Sig") ||
                type.isNameAndEquals("/DocTimeStamp") ||
                (oh.getKey("/FT").isNameAndEquals("/Sig") && oh.hasKey("/V"))) {
                return st_signed;
            }
            // SigFlags bit 2 (AppendOnly): the file itself says that rewriting may invalidate signatures.
            auto flags = oh.getKey("/SigFlags");
            if (flags.isInteger() && (flags.getIntValue() & 2)) {
                merge(st_undecided);
            }
            for (auto const& [key, value]: oh.getDictAsMap()) {
                merge(inspect(value, depth + 1));
            }
        } else if (oh.isArray()) {
            for (auto const& value: oh.getArrayAsVector()) {
                merge(inspect(value, depth + 1));
            }
        }
        return result;
    }

    // `#` in the pattern stands for an integer.
    bool
    like(std::string_view text, std::string_view pattern)
    {
        size_t t = 0;
        for (char c: pattern) {
            if (c != '#') {
                if (t >= text.size() || text[t++] != c) {
                    return false;
                }
                continue;
            }
            if (t < text.size() && text[t] == '-') {
                ++t;
            }
            size_t const start = t;
            while (t < text.size() && text[t] >= '0' && text[t] <= '9') {
                ++t;
            }
            if (t == start) {
                return false;
            }
        }
        return t == text.size();
    }

    char const* const reconstruction = "Attempting to reconstruct cross-reference table";

    // qpdf 12.4.4 warnings that lose nothing by themselves. What a reconstruction may do is checked by revisions().
    bool
    benign(std::string const& text)
    {
        static char const* const patterns[] = {
            // Wrong bookkeeping; every object is still found through the xref.
            "reported number of objects (#) is not one plus the highest object number (#)",
            "xref entry for the xref stream itself is missing - a common error handled correctly by qpdf and most other "
            "applications",
            "extraneous whitespace seen before xref",
            "accepting invalid xref table entry",
            // The object reads as null: missing() refuses if anything refers to it.
            "object has offset 0 - a common error handled correctly by qpdf and most other applications",
            // Reconstruction and what starts it.
            "file is damaged",
            reconstruction,
            "can't find startxref",
            "startxref was more than 1024 bytes before end of file",
            "xref not found",
            "xref syntax invalid",
            "invalid xref entry (obj=#)",
            "expected n n obj",
            "expected # # obj",
        };
        for (auto const* p: patterns) {
            if (like(text, p)) {
                return true;
            }
        }
        return false;
    }

    bool
    is_space(char c)
    {
        return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == '\v' || c == '\0';
    }

    bool
    is_break(char c)
    {
        return is_space(c) || std::strchr("()<>[]{}/%", c) != nullptr;
    }

    bool
    is_digit(char c)
    {
        return c >= '0' && c <= '9';
    }

    // The position after white space and comments.
    size_t
    skip(std::string_view text, size_t at)
    {
        for (; at < text.size(); ++at) {
            if (text[at] == '%') {
                while (at < text.size() && text[at] != '\n' && text[at] != '\r') {
                    ++at;
                }
                if (at == text.size()) {
                    break;
                }
            } else if (!is_space(text[at])) {
                break;
            }
        }
        return at;
    }

    // Reads a whole-token unsigned integer of at most 9 digits after white space, or returns -1.
    int
    integer(std::string_view text, size_t& at)
    {
        at = skip(text, at);
        size_t const start = at;
        while (at < text.size() && is_digit(text[at])) {
            ++at;
        }
        if (at == start || at - start > 9 || (at < text.size() && !is_break(text[at]))) {
            return -1;
        }
        return std::stoi(std::string(text.substr(start, at - start)));
    }

    // What the raw bytes define, wherever it stands: also inside streams, where qpdf's reconstruction looks too.
    struct Raw
    {
        std::set<int> objects;
        bool ambiguous{false};    // an object defined twice, inside another one, or not readable as `N G obj`
        bool no_offset{false};    // the last startxref has no number: qpdf falls back to an earlier one
        bool after_xref{false};   // objects after the last startxref: a later revision that was cut off
        int trailers{0};
        int startxrefs{0};
        int headers{0};

        Raw(char const* data, size_t size)
        {
            std::string_view const text(data, size);
            bool open = false;
            size_t last_object = 0;
            size_t last_startxref = 0;
            auto word = [&](size_t at, size_t len) {
                return (at == 0 || is_break(text[at - 1])) && (at + len == size || is_break(text[at + len]));
            };
            for (size_t i = 0; i < size; ++i) {
                switch (text[i]) {
                case '%':
                    headers += text.substr(i, 5) == "%PDF-";
                    break;
                case 't':
                    trailers += text.substr(i, 7) == "trailer" && word(i, 7);
                    break;
                case 's':
                    if (text.substr(i, 9) == "startxref") {
                        ++startxrefs;
                        last_startxref = i;
                    }
                    break;
                case 'e':
                    if (text.substr(i, 6) == "endobj") {
                        ambiguous |= !open;
                        open = false;
                        i += 5;
                    }
                    break;
                case 'o':
                    if (text.substr(i, 3) == "obj" && word(i, 3)) {
                        int const id = number(text, i);
                        ambiguous |= open || id < 0 || !objects.insert(id).second;
                        open = true;
                        last_object = i;
                    }
                    break;
                default:
                    break;
                }
            }
            if (startxrefs > 0) {
                size_t at = last_startxref + 9;
                no_offset = at >= size || !is_space(text[at]) || integer(text, at) < 0;
            }
            after_xref = startxrefs > 0 && last_object > last_startxref;
        }

      private:
        // N of the `N G ` that ends at `at`, or -1.
        static int
        number(std::string_view text, size_t at)
        {
            int value = -1;
            for (int part = 0; part < 2; ++part) {
                size_t end = at;
                while (end > 0 && is_space(text[end - 1])) {
                    --end;
                }
                size_t start = end;
                while (start > 0 && end - start < 10 && is_digit(text[start - 1])) {
                    --start;
                }
                if (end == at || start == end || end - start > 9) {
                    return -1;
                }
                value = std::stoi(std::string(text.substr(start, end - start)));
                at = start;
            }
            return value;
        }
    };

    // The decoded object stream and where its members start, in the order of its header.
    struct Members
    {
        std::shared_ptr<Buffer> buffer;
        std::vector<std::pair<int, size_t>> starts;

        std::string_view
        text() const
        {
            return {reinterpret_cast<char const*>(buffer->getBuffer()), buffer->getSize()};
        }

        // False if the header is unreadable.
        bool
        read(QPDFObjectHandle stream)
        {
            auto n = stream.getDict().getKey("/N");
            auto first = stream.getDict().getKey("/First");
            if (!n.isInteger() || !first.isInteger() || first.getIntValue() < 0) {
                return false;
            }
            buffer = stream.getStreamData(qpdf_dl_specialized);
            size_t at = 0;
            for (long long i = 0; i < n.getIntValue(); ++i) {
                int const id = integer(text(), at);
                int const offset = id < 0 ? -1 : integer(text(), at);
                if (offset < 0) {
                    return false;
                }
                starts.emplace_back(id, static_cast<size_t>(first.getIntValue()) + static_cast<size_t>(offset));
            }
            return true;
        }
    };

    // After a reconstruction qpdf's choice is safe only if there was nothing to choose: one definition of every object,
    // one trailer, no embedded PDF in clear.
    bool
    single_revision(QPDF& pdf, Raw& raw)
    {
        if (raw.ambiguous || raw.headers > 1 || raw.startxrefs > 1) {
            return false;
        }
        auto const table = pdf.getXRefTable();
        std::set<int> known;
        for (auto const& [og, entry]: table) {
            if (entry.getType() == 1) {
                known.insert(og.getObj());
            }
        }
        for (int id: raw.objects) {
            if (!known.count(id)) {
                return false;
            }
        }
        int trailers = raw.trailers;
        for (auto oh: pdf.getAllObjects()) {
            if (!oh.isStream()) {
                continue;
            }
            auto dict = oh.getDict();
            auto type = dict.getKey("/Type");
            trailers += type.isNameAndEquals("/XRef");
            if (type.isNameAndEquals("/ObjStm") || (dict.hasKey("/First") && dict.hasKey("/N"))) {
                Members members;
                if (!members.read(oh)) {
                    return false;
                }
                for (auto const& [id, start]: members.starts) {
                    if (!raw.objects.insert(id).second) {
                        return false;
                    }
                }
            }
        }
        return trailers <= 1;
    }

    // Every node has its kids and /Count is the number of pages below it.
    bool
    counted(QPDFObjectHandle node, int depth, long long& total)
    {
        if (depth > max_depth || !node.isDictionary()) {
            return false;
        }
        if (!node.hasKey("/Kids")) {
            ++total;
            return node.getKey("/Type").isNameAndEquals("/Page");
        }
        auto kids = node.getKey("/Kids");
        if (!kids.isArray()) {
            return false;
        }
        long long below = 0;
        for (auto const& kid: kids.getArrayAsVector()) {
            if (!counted(kid, depth + 1, below)) {
                return false;
            }
        }
        total += below;
        auto count = node.getKey("/Count");
        return count.isInteger() && count.getIntValue() == below;
    }

    // A complete zlib stream with the right checksum, or no data at all. qpdf accepts a wrong checksum silently.
    bool
    inflates(Buffer& in)
    {
        if (in.getSize() == 0) {
            return true;
        }
        z_stream z{};
        if (inflateInit(&z) != Z_OK) {
            return false;
        }
        std::vector<unsigned char> out(1 << 16);
        z.next_in = in.getBuffer();
        z.avail_in = static_cast<uInt>(in.getSize());
        int result = Z_OK;
        while (result == Z_OK) {
            z.next_out = out.data();
            z.avail_out = static_cast<uInt>(out.size());
            result = inflate(&z, Z_NO_FLUSH);
        }
        inflateEnd(&z);
        return result == Z_STREAM_END;
    }

    // The checksum is checked when Flate is the outermost filter; the other cases rely on qpdf's decoder.
    bool
    decodes(QPDFObjectHandle stream)
    {
        if (!stream.isStream()) {
            return false;
        }
        auto filter = stream.getDict().getKey("/Filter");
        if (filter.isArray() && filter.getArrayNItems() > 0) {
            filter = filter.getArrayItem(0);
        }
        if ((filter.isNameAndEquals("/FlateDecode") || filter.isNameAndEquals("/Fl")) &&
            !inflates(*stream.getRawStreamData())) {
            return false;
        }
        Pl_Discard discard;
        bool filtered = false;
        return stream.pipeStreamData(&discard, &filtered, 0, qpdf_dl_generalized) && filtered;
    }

    // The references in the first object of `text`, except /Length (qpdf resolves it while reading). False if the object
    // does not end or has a reference written in another way.
    bool
    references(std::string_view text, std::vector<QPDFObjGen>& out)
    {
        size_t depth = 0;
        std::vector<int> numbers;
        bool length = false; // the last token was the name /Length
        size_t at = 0;
        while ((at = skip(text, at)) < text.size()) {
            char const c = text[at];
            bool const twice = at + 1 < text.size() && text[at + 1] == c;
            if (is_digit(c)) {
                numbers.push_back(integer(text, at));
                if (numbers.back() < 0) { // a real number, or too long to refer to anything
                    numbers.clear();
                    while (at < text.size() && !is_break(text[at])) {
                        ++at;
                    }
                }
                continue;
            }
            if (c == 'R' && (at + 1 == text.size() || is_break(text[at + 1]))) {
                if (numbers.size() < 2) { // qpdf also accepts a sign and any number of leading zeros
                    return false;
                }
                if (!length) {
                    out.emplace_back(numbers[numbers.size() - 2], numbers.back());
                }
                ++at;
            } else if (c == '(') {
                int open = 0;
                do {
                    if (text[at] == '\\') {
                        ++at;
                    } else {
                        open += text[at] == '(' ? 1 : text[at] == ')' ? -1 : 0;
                    }
                    ++at;
                } while (open > 0 && at < text.size());
                if (open > 0) {
                    return false;
                }
            } else if (c == '[' || (c == '<' && twice)) {
                ++depth;
                at += c == '[' ? 1 : 2;
            } else if (c == ']' || (c == '>' && twice)) {
                if (depth == 0) {
                    return false;
                }
                --depth;
                at += c == ']' ? 1 : 2;
            } else if (c == '<') {
                at = text.find('>', at);
                if (at == std::string_view::npos) {
                    return false;
                }
                ++at;
            } else {
                size_t const start = at++;
                while (at < text.size() && !is_break(text[at])) {
                    ++at;
                }
                length = text.substr(start, at - start) == "/Length";
                numbers.clear();
                if (depth == 0) {
                    return true;
                }
                continue;
            }
            length = false;
            numbers.clear();
            if (depth == 0) {
                return true;
            }
        }
        return depth == 0;
    }

    // The same references in the object as qpdf read it. A reference it could not follow is a direct null there.
    size_t
    references(QPDFObjectHandle oh, int depth)
    {
        size_t total = 0;
        auto add = [&total, depth](QPDFObjectHandle const& value) {
            total += value.isIndirect() ? 1 : depth < max_depth ? references(value, depth + 1) : 0;
        };
        if (oh.isStream()) {
            oh = oh.getDict();
        }
        if (oh.isDictionary()) {
            for (auto const& [key, value]: oh.getDictAsMap()) {
                if (key != "/Length") {
                    add(value);
                }
            }
        } else if (oh.isArray()) {
            for (auto const& value: oh.getArrayAsVector()) {
                add(value);
            }
        }
        return total;
    }

    // The text of an object in the file, through the xref that qpdf uses.
    class Source
    {
      public:
        Source(QPDF& pdf, std::string_view all) :
            pdf(pdf),
            table(pdf.getXRefTable()),
            file(all)
        {
            // Offsets count from the header, as in qpdf.
            for (size_t at = all.find("%PDF-"); at < 1024; at = all.find("%PDF-", at + 1)) {
                size_t p = at + 5;
                while (p < all.size() && is_digit(all[p])) {
                    ++p;
                }
                if (p > at + 5 && p + 1 < all.size() && all[p] == '.' && is_digit(all[p + 1])) {
                    file = all.substr(at);
                    break;
                }
            }
        }

        std::string_view
        at(long long offset) const
        {
            return offset > 0 && static_cast<size_t>(offset) < file.size() ? file.substr(static_cast<size_t>(offset))
                                                                          : std::string_view();
        }

        // Empty if the file does not have the object.
        std::string_view
        find(QPDFObjGen og)
        {
            auto const entry = table.find(og);
            if (entry == table.end()) {
                return {};
            }
            if (entry->second.getType() == 1) {
                auto const text = at(entry->second.getOffset());
                size_t p = 0;
                if (integer(text, p) != og.getObj() || integer(text, p) != og.getGen()) {
                    return {};
                }
                p = skip(text, p);
                return text.substr(p, 3) == "obj" ? text.substr(skip(text, p + 3)) : std::string_view();
            }
            int const id = entry->second.getObjStreamNumber();
            auto [known, added] = streams.try_emplace(id);
            auto& members = known->second;
            if (added) {
                auto stream = pdf.getObject(id, 0);
                if (!stream.isStream() || !members.read(stream)) {
                    members.starts.clear();
                }
                for (size_t i = 0; i < members.starts.size(); ++i) {
                    index.try_emplace({id, members.starts[i].first}, i);
                }
            }
            auto const member = index.find({id, og.getObj()});
            if (member == index.end()) {
                return {};
            }
            auto const text = members.text();
            size_t const start = members.starts[member->second].second;
            size_t const end =
                member->second + 1 < members.starts.size() ? members.starts[member->second + 1].second : text.size();
            if (start >= end || end > text.size()) {
                return {};
            }
            auto const body = text.substr(start, end - start);
            return body.substr(skip(body, 0));
        }

      private:
        QPDF& pdf;
        std::map<QPDFObjGen, QPDFXRefEntry> table;
        std::string_view file;
        std::map<int, Members> streams;
        std::map<std::pair<int, int>, size_t> index; // (object stream, object) -> position in Members::starts
    };

    // Everything the trailer leads to (Root and Info) is in the file and was read by qpdf; returns what is not, or "".
    // qpdf turns a reference to an object it does not know into a direct null without a warning, the same as a `null`
    // written in the file, which is legal. So the references come from the source text, not from qpdf's objects.
    // Page contents and form XObjects must also decode; other streams (images, fonts) are copied, not decoded.
    std::string
    missing(QPDF& pdf, std::string_view file)
    {
        Source source(pdf, file);
        std::vector<QPDFObjGen> todo;
        QPDFObjGen::set seen;
        auto follow = [&](std::string_view text, QPDFObjectHandle oh, std::string const& name) -> std::string {
            std::vector<QPDFObjGen> found;
            bool const ended = references(text, found);
            for (auto const& og: found) {
                if (seen.add(og)) {
                    if (source.find(og).empty()) {
                        return "missing: object " + og.unparse(' ') + ", needed by " + name;
                    }
                    todo.emplace_back(og);
                }
            }
            return ended && found.size() == references(oh, 0) ? "" : "missing: " + name + " was not read completely";
        };
        auto trailer = pdf.getTrailer();
        auto const start = source.at(trailer.getParsedOffset());
        if (start.substr(0, 2) != "<<") {
            return "missing: the trailer was not read completely";
        }
        auto lost = follow(start, trailer, "the trailer");
        while (lost.empty() && !todo.empty()) {
            auto const og = todo.back();
            todo.pop_back();
            auto const name = "object " + og.unparse(' ');
            auto const text = source.find(og);
            auto oh = pdf.getObject(og);
            if (oh.isNull() && text.substr(0, 4) != "null") {
                return "missing: " + name + " was not read completely";
            }
            lost = follow(text, oh, name);
            if (!lost.empty()) {
                break;
            }
            if (oh.isStream()) {
                if (oh.getDict().getKey("/Subtype").isNameAndEquals("/Form") && !decodes(oh)) {
                    return "stream: " + name + " does not decode";
                }
            } else if (oh.isDictionary() && oh.getKey("/Type").isNameAndEquals("/Page")) {
                auto contents = oh.getKey("/Contents");
                auto const parts = contents.isArray() ? contents.getArrayAsVector() : std::vector{contents};
                for (auto const& part: parts) {
                    if (!part.isNull() && !decodes(part)) {
                        return "stream: the contents of " + name + " do not decode";
                    }
                }
            }
        }
        return lost;
    }

    Status
    repair(char const* data, size_t size, size_t max_output)
    {
        QPDF pdf;
        pdf.setSuppressWarnings(true);
        Status status = st_ok;
        bool reconstructed = false;
        std::string unknown; // the first warning that is not benign, whatever its position
        auto collect = [&]() {
            for (auto const& w: pdf.getWarnings()) {
                reconstructed |= w.getMessageDetail() == reconstruction;
                if (unknown.empty() && !benign(w.getMessageDetail())) {
                    unknown = w.what();
                }
                if (static_cast<size_t>(warnings++) < max_messages) {
                    message += std::string(w.what()) + "\n";
                }
            }
        };
        try {
            pdf.processMemoryFile("pdf", data, size);
            if (pdf.isEncrypted() || pdf.getTrailer().hasKey("/Encrypt")) {
                return st_encrypted;
            }
            // Every object qpdf knows, reachable or not, including the members of object streams.
            for (auto const& oh: pdf.getAllObjects()) {
                auto s = inspect(oh, 0);
                if (s == st_signed) {
                    return s;
                }
                if (s != st_ok) {
                    status = s;
                }
            }
            if (status != st_ok) {
                return status;
            }
            collect();
            Raw raw(data, size);
            if (raw.after_xref || ((reconstructed || raw.no_offset) && !single_revision(pdf, raw))) {
                message = "more than one candidate for an object or a revision";
                return st_revision;
            }
            pages = static_cast<int>(pdf.getAllPages().size());
            auto root = pdf.getRoot();
            long long total = 0;
            // qpdf flattens the page tree and corrects /Count when it drops a page, not always with a warning: a `null` kid
            // has no owner to report to. Nothing else here pushes attributes, so that is the trace it leaves.
            bool const whole = !pdf.everPushedInheritedAttributesToPages() &&
                counted(root.getKey("/Pages"), 0, total) && total == pages;
            std::string const lost = whole ? missing(pdf, {data, size}) : "page tree: a page is missing or damaged";
            collect();
            if (!unknown.empty() || !lost.empty()) {
                message = unknown.empty() ? lost : "qpdf: " + unknown;
                return st_lost;
            }
            if (pages == 0) {
                message = "no pages";
                return st_failed;
            }
            Capped out(max_output);
            QPDFWriter w(pdf);
            w.setOutputPipeline(&out);
            w.setObjectStreamMode(qpdf_o_disable); // nothing stays hidden from the checks that follow
            w.setDecodeLevel(qpdf_dl_none);        // stream bytes are copied as they are
            w.setCompressStreams(false);
            w.setPreserveEncryption(false);
            w.setDeterministicID(true); // same input, same output
            w.write();
            collect();
            if (!unknown.empty()) {
                message = "qpdf: " + unknown;
                return st_lost;
            }
            return out.exceeded ? st_too_large : st_ok;
        } catch (QPDFExc const& e) {
            collect();
            message += e.what();
            return e.getErrorCode() == qpdf_e_password ? st_encrypted : st_failed;
        }
    }
} // namespace

extern "C" {
int
eid_repair(char const* data, size_t size, size_t max_output)
{
    try {
        return repair(data, size, max_output);
    } catch (std::exception const& e) {
        message = e.what();
    } catch (...) {
        message = "unknown exception";
    }
    return st_failed;
}

char const*
eid_repair_output()
{
    return output.data();
}

size_t
eid_repair_output_size()
{
    return output.size();
}

int
eid_repair_pages()
{
    return pages;
}

int
eid_repair_warnings()
{
    return warnings;
}

char const*
eid_repair_message()
{
    return message.c_str();
}
}
