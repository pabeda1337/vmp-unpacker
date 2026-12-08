#include "includes.h"

namespace vmp {

	[[nodiscard]] result< bytes > decompress_lzma( byte_view props, byte_view compressed, std::size_t limit, bool* eof_out ) {
		if( eof_out ) *eof_out = false;
		if( props.size( ) != k_lzma_props_size )
			return std::unexpected( std::format( "LZMA props must be {} bytes, got {}", k_lzma_props_size, props.size( ) ) );

		std::array< std::byte, 13 > header{ };
		std::ranges::copy( props, header.begin( ) );
		write_le< std::uint64_t >( header, 5, 0xFFFFFFFFFFFFFFFFULL );

		lzma_stream stream = LZMA_STREAM_INIT;
		if( lzma_alone_decoder( &stream, UINT64_MAX ) != LZMA_OK )
			return std::unexpected( "failed to initialise LZMA decoder" );

		auto cleanup = std::unique_ptr< lzma_stream, void( * )( lzma_stream* ) >{
			&stream, [ ]( lzma_stream* s ){ lzma_end( s ); }
		};

		bytes             out;
		const std::size_t initial = std::min< std::size_t >( limit, static_cast< std::size_t >( 1 ) << 16 );
		out.resize( initial );
		std::size_t out_used = 0;
		bool        hit_cap  = false;
		bool        eof      = false;

		auto run = [ & ]( byte_view input, lzma_action action ) -> result< void > {
			stream.next_in  = reinterpret_cast< const std::uint8_t* >( input.data( ) );
			stream.avail_in = input.size( );

			while( true ) {
				if( out_used == out.size( ) ) {
					if( out.size( ) >= limit ) { hit_cap = true; return { }; }
					const std::size_t next = std::min< std::size_t >( limit, out.size( ) * 2 );
					out.resize( next );
				}
				stream.next_out  = reinterpret_cast< std::uint8_t* >( out.data( ) + out_used );
				stream.avail_out = out.size( ) - out_used;

				const auto ret = lzma_code( &stream, action );
				out_used       = out.size( ) - stream.avail_out;

				if( ret == LZMA_STREAM_END ) { eof = true; return { }; }
				if( ret != LZMA_OK )
					return std::unexpected( std::format( "lzma_code failed with code {}", static_cast< int >( ret ) ) );

				if( action == LZMA_RUN && stream.avail_in == 0 ) return { };
			}
		};

		if( auto r = run( byte_view{ header }, LZMA_RUN    ); !r ) return std::unexpected( r.error( ) );
		if( !hit_cap && !eof ) {
			if( auto r = run( compressed, LZMA_FINISH ); !r ) return std::unexpected( r.error( ) );
		}

		if( eof_out ) *eof_out = eof;
		out.resize( out_used );
		return out;
	}

	[[nodiscard]] bool probe_lzma( byte_view props, byte_view compressed ) noexcept {
		auto r = decompress_lzma( props, compressed, k_lzma_probe_size );
		if( !r ) return false;
		return !r->empty( );
	}

}
