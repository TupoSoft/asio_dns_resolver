#pragma once

#include <cstdint>

namespace tuposoft::asio::dns {
    enum class qclass : std::uint16_t {
        INET = 1,
        CS,
        CH,
        HS,
    };
} // namespace tuposoft::asio::dns
