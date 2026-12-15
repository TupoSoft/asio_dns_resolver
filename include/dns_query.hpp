#pragma once

#include "boost/json.hpp"
#include "dns_header.hpp"
#include "dns_question.hpp"

namespace json = boost::json;

namespace tuposoft::asio::dns {
    struct dns_query {
        dns_header header;
        dns_question question;
    };

    auto tie_dns_query(const dns_query &query);

    auto operator==(const dns_query &first, const dns_query &second) -> bool;

    auto operator<<(std::ostream &output, const dns_query &request) -> decltype(output);

    auto operator>>(std::istream &input, dns_query &request) -> decltype(input);

    auto tag_invoke(json::value_from_tag, json::value &value, const dns_query &query) -> void;
} // namespace tuposoft::asio::dns
