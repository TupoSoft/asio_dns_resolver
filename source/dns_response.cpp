#include "dns_response.hpp"

namespace tuposoft::asio::dns {
    auto tie_dns_response(const dns_response &response) {
        return std::tie(response.header, response.question, response.answers);
    }

    auto operator==(const dns_response &first, const dns_response &second) -> bool {
        return tie_dns_response(first) == tie_dns_response(second);
    }

    auto operator>>(std::istream &input, dns_response &response) -> decltype(input) {
        auto parsed = dns_response{};

        input >> parsed.header;
        input >> parsed.question;

        parsed.answers.reserve(parsed.header.ancount);

        for (std::uint16_t i = 0; i < parsed.header.ancount; ++i) {
            auto answer = dns_answer{};
            input >> answer;
            parsed.answers.push_back(std::move(answer));
        }

        response = std::move(parsed);
        return input;
    }

    auto tag_invoke(json::value_from_tag /*unused*/, json::value &value, const dns_response &response) -> void {
        value = {
                {"header", json::value_from(response.header)},
                {"question", json::value_from(response.question)},
                {"answers", json::value_from(response.answers)},
        };
    }
} // namespace tuposoft::asio::dns
