#include "dns_question.hpp"

#include <boost/asio.hpp>
#include <utility>

namespace tuposoft::asio::dns {
    auto tie_dns_question(const dns_question &question) {
        return std::tie(question.qname, question.type, question.cls);
    }

    auto operator==(const dns_question &first, const dns_question &second) -> bool {
        return tie_dns_question(first) == tie_dns_question(second);
    }

    auto operator<<(std::ostream &output, const dns_question &question) -> decltype(output) {
        const auto label_format = to_dns_label_format(question.qname);
        output.write(std::string{label_format.begin(), label_format.end()}.c_str(),
                     static_cast<std::streamsize>(label_format.size()));

        write_big_endian(output, std::to_underlying(question.type));
        write_big_endian(output, std::to_underlying(question.cls));

        return output;
    }

    auto operator>>(std::istream &input, dns_question &question) -> decltype(input) {
        question.qname = from_dns_label_format(input);
        question.type = static_cast<qtype>(read_big_endian(input));
        question.cls = static_cast<qclass>(read_big_endian(input));

        return input;
    }

    auto tag_invoke(boost::json::value_from_tag /*unused*/, boost::json::value &value, const dns_question &question)
            -> void {
        const auto &[qname, type, cls] = question;

        value = {
                {"qname", qname},
                {"type", std::to_underlying(type)},
                {"cls", std::to_underlying(cls)},
        };
    }
} // namespace tuposoft::asio::dns
