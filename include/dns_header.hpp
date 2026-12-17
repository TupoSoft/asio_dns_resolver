#pragma once

#include <boost/json.hpp>
#include <iostream>

#include "common.hpp"

namespace tuposoft::asio::dns {
    enum class response_code : std::uint8_t {
        no_error,
        format_error,
        server_failure,
        name_error,
        not_implemented,
        refused,
    };

    struct dns_header {
        std::uint16_t id{}; // Identification

        std::uint8_t rd : 1 {1}; // Recursion Desired
        std::uint8_t tc : 1 {}; // Truncated Message
        std::uint8_t aa : 1 {}; // Authoritative Answer
        std::uint8_t opcode : 4 {}; // Opcode
        std::uint8_t qr : 1 {}; // Query/Response uint8_t

        response_code rcode : 4 {}; // Response Code
        std::uint8_t cd : 1 {}; // Checking Disabled
        std::uint8_t ad : 1 {}; // Authenticated Data
        std::uint8_t z : 1 {}; // Reserved
        std::uint8_t ra : 1 {}; // Recursion Available

        std::uint16_t qdcount{1}; // Number of question entries
        std::uint16_t ancount{}; // Number of answer entries
        std::uint16_t nscount{}; // Number of authority entries
        std::uint16_t arcount{}; // Number of resource entries
    };

    auto dns_header_to_tuple(const dns_header &header);

    auto operator==(const dns_header &first, const dns_header &second) -> bool;

    auto operator>>(std::istream &input, dns_header &header) -> decltype(input);

    auto operator<<(std::ostream &output, const dns_header &header) -> decltype(output);

    auto tag_invoke(boost::json::value_from_tag, boost::json::value &value, const dns_header &header) -> void;

    enum class flag_positions : std::uint8_t {
        RD_POSITION = 8U,
        TC_POSITION = 9U,
        AA_POSITION = 10U,
        OPCODE_POSITION = 11U,
        QR_POSITION = 15U,
        RCODE_POSITION = 0U,
        CD_POSITION = 4U,
        AD_POSITION = 5U,
        Z_POSITION = 6U,
        RA_POSITION = 7U,
    };
} // namespace tuposoft::asio::dns
