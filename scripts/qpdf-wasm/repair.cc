// The whole native surface of `/repair`: read a damaged PDF from memory with qpdf, refuse what must not be rewritten,
// write a clean copy. Called once per worker (bin/eid-repair.worker.js). src/repair.ts checks the result again.
#include <qpdf/Constants.h>
#include <qpdf/Pipeline.hh>
#include <qpdf/QPDF.hh>
#include <qpdf/QPDFExc.hh>
#include <qpdf/QPDFObjectHandle.hh>
#include <qpdf/QPDFWriter.hh>

#include <cstdint>
#include <exception>
#include <string>

namespace
{
    // Keep in step with bin/eid-repair.worker.js.
    enum Status { st_ok = 0, st_failed = 1, st_encrypted = 2, st_signed = 3, st_undecided = 4, st_too_large = 5 };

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

    Status
    repair(char const* data, size_t size, size_t max_output)
    {
        QPDF pdf;
        pdf.setSuppressWarnings(true);
        Status status = st_ok;
        auto collect = [&pdf]() {
            for (auto const& w: pdf.getWarnings()) {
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
            pages = static_cast<int>(pdf.getAllPages().size());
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
