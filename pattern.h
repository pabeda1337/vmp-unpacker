#pragma once

#include <cstddef>
#include <optional>
#include <string_view>

#include "types.h"

namespace vmp {

	[[nodiscard]] bytes                        parse_hex_pattern( std::string_view pattern, bool allow_dollar = false );
	[[nodiscard]] bool                         matches_at       ( byte_view data, byte_view pattern, std::size_t offset ) noexcept;
	[[nodiscard]] std::optional< std::size_t > find_pattern     ( byte_view data, byte_view pattern ) noexcept;
	[[nodiscard]] std::size_t                  count_pattern    ( byte_view data, byte_view pattern ) noexcept;

}
