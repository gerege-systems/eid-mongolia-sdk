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

#include <cctype>
#include <cstring>
#include <exception>
#include <set>
#include <string>
#include <string_view>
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
            // The object reads as null: complete() refuses if a page needs it.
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

    // What the raw bytes define, wherever it stands: also inside streams, where qpdf's reconstruction looks too.
    struct Raw
    {
        std::set<int> objects;
        bool ambiguous{false};    // an object defined twice, inside another one, or not readable as `N G obj`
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
                while (start > 0 && end - start < 10 && std::isdigit(static_cast<unsigned char>(text[start - 1]))) {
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

    // Adds the members of an object stream; false if it is unreadable or a member is already defined.
    bool
    members(QPDFObjectHandle stream, std::set<int>& objects)
    {
        auto n = stream.getDict().getKey("/N");
        if (!n.isInteger()) {
            return false;
        }
        auto const buffer = stream.getStreamData(qpdf_dl_specialized);
        std::string_view const text(reinterpret_cast<char const*>(buffer->getBuffer()), buffer->getSize());
        size_t at = 0;
        auto next = [&text, &at]() {
            while (at < text.size() && is_space(text[at])) {
                ++at;
            }
            size_t const start = at;
            while (at < text.size() && at - start < 10 && text[at] >= '0' && text[at] <= '9') {
                ++at;
            }
            return at == start || at - start > 9 ? -1 : std::stoi(std::string(text.substr(start, at - start)));
        };
        for (long long i = 0; i < n.getIntValue(); ++i) {
            int const id = next();
            if (id < 0 || next() < 0 || !objects.insert(id).second) {
                return false;
            }
        }
        return true;
    }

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
            if ((type.isNameAndEquals("/ObjStm") || (dict.hasKey("/First") && dict.hasKey("/N"))) &&
                !members(oh, raw.objects)) {
                return false;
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

    // Everything the pages lead to is there. qpdf reads a reference to a missing object as null, without a warning, so a
    // null counts as lost, except in a destination ([page /XYZ null null null]) and in keys that show nothing.
    // Page contents and form XObjects must also decode; other streams (images, fonts) are copied, not decoded.
    bool
    complete(QPDFObjectHandle root)
    {
        std::vector<QPDFObjectHandle> todo;
        QPDFObjGen::set seen;
        for (auto const& [key, value]: root.getDictAsMap()) {
            if (key == "/Pages" || key == "/AcroForm" || key == "/OCProperties") {
                if (value.isNull()) {
                    return false;
                }
                todo.emplace_back(value);
            }
        }
        while (!todo.empty()) {
            auto oh = todo.back();
            todo.pop_back();
            if (oh.isIndirect() && !seen.add(oh.getObjGen())) {
                continue;
            }
            if (oh.isArray()) {
                auto const items = oh.getArrayAsVector();
                bool const destination = items.size() > 1 && items[1].isName() &&
                    (items[1].getName() == "/XYZ" || items[1].getName().rfind("/Fit", 0) == 0);
                for (auto const& item: items) {
                    if (!item.isNull()) {
                        todo.emplace_back(item);
                    } else if (!destination) {
                        return false;
                    }
                }
                continue;
            }
            if (oh.isStream()) {
                auto dict = oh.getDict();
                if (dict.getKey("/Subtype").isNameAndEquals("/Form") && !decodes(oh)) {
                    return false;
                }
                oh = dict;
            }
            if (!oh.isDictionary()) {
                continue;
            }
            if (oh.getKey("/Type").isNameAndEquals("/Page") && oh.hasKey("/Contents")) {
                auto contents = oh.getKey("/Contents");
                auto const parts = contents.isArray() ? contents.getArrayAsVector() : std::vector{contents};
                for (auto const& part: parts) {
                    if (!decodes(part)) {
                        return false;
                    }
                }
            }
            for (auto const& [key, value]: oh.getDictAsMap()) {
                if (!value.isNull()) {
                    todo.emplace_back(value);
                } else if (key != "/Metadata" && key != "/PieceInfo" && key != "/Thumb") {
                    return false;
                }
            }
        }
        return true;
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
            if (raw.after_xref || (reconstructed && !single_revision(pdf, raw))) {
                message = "more than one candidate for an object or a revision";
                return st_revision;
            }
            pages = static_cast<int>(pdf.getAllPages().size());
            auto root = pdf.getRoot();
            long long total = 0;
            // qpdf flattens the page tree and corrects /Count when it drops a page, not always with a warning: a `null` kid
            // has no owner to report to. Nothing else here pushes attributes, so that is the trace it leaves.
            bool const whole = !pdf.everPushedInheritedAttributesToPages() &&
                counted(root.getKey("/Pages"), 0, total) && total == pages && complete(root);
            collect();
            if (!unknown.empty() || !whole) {
                message = unknown.empty() ? "a page, or an object that a page needs, is missing or damaged" : unknown;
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
                message = unknown;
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
