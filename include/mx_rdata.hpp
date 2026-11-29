#pragma once

#include <boost/json.hpp>

#include "common.hpp"

namespace tuposoft::asio::dns {
    struct mx_rdata {
        std::uint16_t preference{};
        std::string mx;
    };

    auto operator==(const mx_rdata &, const mx_rdata &) -> bool;

    auto tie_mx_rdata(const mx_rdata &);

    auto tag_invoke(boost::json::value_from_tag, boost::json::value &, const mx_rdata &) -> void;
} // namespace tuposoft::asio::dns
