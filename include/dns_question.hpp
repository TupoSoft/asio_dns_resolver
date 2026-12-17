#pragma once

#include <boost/json.hpp>
#include <string>

#include "qclass.hpp"
#include "qtype.hpp"

namespace tuposoft::asio::dns {
    struct dns_question {
        std::string qname;
        qtype type;
        qclass cls{qclass::INET};
    };

    auto operator==(const dns_question &, const dns_question &) -> bool;

    auto tie_dns_question(const dns_question &question);

    auto operator<<(std::ostream &output, const dns_question &question) -> decltype(output);

    auto operator>>(std::istream &input, dns_question &question) -> decltype(input);

    auto tag_invoke(boost::json::value_from_tag, boost::json::value &value, const dns_question &question) -> void;
} // namespace tuposoft::asio::dns
