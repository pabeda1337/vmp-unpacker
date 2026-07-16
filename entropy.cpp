#include "includes.h"

namespace vmp {

	[[nodiscard]] double calculate_entropy( byte_view data ) noexcept {
		if( data.empty( ) ) return 0.0;

		std::array< std::size_t, 256 > freq{ };
		for( auto x : data ) ++freq[ u8( x ) ];

		const double len     = static_cast< double >( data.size( ) );
		double       entropy = 0.0;

		for( auto c : freq ) {
			if( c == 0 ) continue;
			const double p = static_cast< double >( c ) / len;
			entropy -= p * std::log2( p );
		}
		return entropy;
	}

}
