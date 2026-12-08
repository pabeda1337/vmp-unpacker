#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>

#include "types.h"

namespace vmp {

	template< std::unsigned_integral t >
	[[nodiscard]] __forceinline constexpr t read_le( byte_view data, std::size_t offset ) noexcept {
		t value{ };
		for( std::size_t i = 0; i < sizeof( t ); ++i ) {
			value |= static_cast< t >( std::to_integer< std::uint8_t >( data[ offset + i ] ) ) << ( i * 8 );
		}
		return value;
	}

	template< std::unsigned_integral t >
	__forceinline constexpr void write_le( byte_span data, std::size_t offset, t value ) noexcept {
		for( std::size_t i = 0; i < sizeof( t ); ++i ) {
			data[ offset + i ] = static_cast< std::byte >( value & 0xFF );
			value >>= 8;
		}
	}

	[[nodiscard]] __forceinline constexpr std::byte    b ( std::uint8_t v ) noexcept { return std::byte{ v }; }
	[[nodiscard]] __forceinline constexpr std::uint8_t u8( std::byte    v ) noexcept { return std::to_integer< std::uint8_t >( v ); }

	[[nodiscard]] __forceinline constexpr std::uint32_t rol32( std::uint32_t v, unsigned n ) noexcept {
		n &= 31;
		return ( v << n ) | ( v >> ( ( 32 - n ) & 31 ) );
	}

}
