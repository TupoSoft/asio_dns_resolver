#pragma once

#include "dns_answer.hpp"
#include "dns_query.hpp"

namespace tuposoft::asio::dns {
    struct dns_response : dns_query {
        std::vector<dns_answer> answers;
    };

    auto tie_dns_response(const dns_response &response);

    auto operator==(const dns_response &first, const dns_response &second) -> bool;

    auto operator>>(std::istream &input, dns_response &response) -> decltype(input);

    auto tag_invoke(json::value_from_tag, json::value &value, const dns_response &response) -> void;
} // namespace tuposoft::asio::dns
