#include "includes.h"

namespace vmp {

	[[nodiscard]] bytes parse_hex_pattern( std::string_view pattern, bool allow_dollar ) {
		bytes              out;
		std::istringstream iss{ std::string{ pattern } };
		std::string        token;

		while( iss >> token ) {
			if( token == "??" || ( allow_dollar && token == "$$" ) ) {
				out.push_back( b( 0xFF ) );
				continue;
			}

			unsigned int v = 0;
			auto         r = std::from_chars( token.data( ), token.data( ) + token.size( ), v, 16 );
			if( r.ec != std::errc{ } ) v = 0;
			out.push_back( b( static_cast< std::uint8_t >( v ) ) );
		}
		return out;
	}

	[[nodiscard]] bool matches_at( byte_view data, byte_view pattern, std::size_t offset ) noexcept {
		if( offset + pattern.size( ) > data.size( ) ) return false;

		for( std::size_t j = 0; j < pattern.size( ); ++j ) {
			if( u8( pattern[ j ] ) != 0xFF && data[ offset + j ] != pattern[ j ] ) return false;
		}
		return true;
	}

	[[nodiscard]] std::optional< std::size_t > find_pattern( byte_view data, byte_view pattern ) noexcept {
		if( pattern.empty( ) || data.size( ) < pattern.size( ) ) return std::nullopt;

		for( std::size_t i = 0; i + pattern.size( ) <= data.size( ); ++i ) {
			if( matches_at( data, pattern, i ) ) return i;
		}
		return std::nullopt;
	}

	[[nodiscard]] std::size_t count_pattern( byte_view data, byte_view pattern ) noexcept {
		std::size_t count = 0;
		std::size_t off   = 0;

		while( true ) {
			auto sub = data.subspan( off );
			auto idx = find_pattern( sub, pattern );
			if( !idx ) break;

			++count;
			off += *idx + pattern.size( );
			if( off >= data.size( ) ) break;
		}
		return count;
	}

}
