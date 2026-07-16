#include "includes.h"

namespace vmp {

	[[nodiscard]] result< bytes > read_file( const std::filesystem::path& path ) {
		std::ifstream in{ path, std::ios::binary | std::ios::ate };
		if( !in ) return std::unexpected( std::format( "could not open {}", path.string( ) ) );

		const auto size = static_cast< std::streamsize >( in.tellg( ) );
		in.seekg( 0 );

		bytes buf( static_cast< std::size_t >( size ) );
		if( !in.read( reinterpret_cast< char* >( buf.data( ) ), size ) )
			return std::unexpected( std::format( "read failed for {}", path.string( ) ) );
		return buf;
	}

	[[nodiscard]] result< void > write_file( const std::filesystem::path& path, byte_view data ) {
		std::ofstream out{ path, std::ios::binary | std::ios::trunc };
		if( !out ) return std::unexpected( std::format( "could not open {} for writing", path.string( ) ) );

		if( !out.write( reinterpret_cast< const char* >( data.data( ) ), static_cast< std::streamsize >( data.size( ) ) ) )
			return std::unexpected( std::format( "write failed for {}", path.string( ) ) );
		return { };
	}

}
