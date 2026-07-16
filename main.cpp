#include "includes.h"

int main( int argc, char** argv ) {
	using namespace vmp;

	if( argc < 3 ) {
		std::println( stderr, "Usage: {} <packed.exe> <output.exe>", argv[ 0 ] );
		return 1;
	}

	const std::filesystem::path packed_path  { argv[ 1 ] };
	const std::filesystem::path unpacked_path{ argv[ 2 ] };

	auto data = read_file( packed_path );
	if( !data ) {
		std::println( stderr, "Error reading input file: {}", data.error( ) );
		return 1;
	}
	std::println( "Loaded \"{}\" - {} bytes\n", packed_path.string( ), data->size( ) );

	if( auto pe = parse_pe( bytes{ *data } ); !pe ) {
		std::println( stderr, "Error parsing pe file: {}", pe.error( ) );
		return 1;
	}

	const auto vmp = detect_vmprotect( bytes{ *data } );
	if( !vmp.detected ) std::println( "Warning: VMProtect signature not found. The file may still be packed" );
	else                std::println( "{}", vmp.to_string( ) );

	std::println( "" );
	auto unpacked = unpack_pe( std::move( *data ) );
	if( !unpacked ) {
		std::println( stderr, "\nUnpacking failed: {}", unpacked.error( ) );
		return 1;
	}
	std::println( "\nUnpacked image size: {} bytes", unpacked->size( ) );

	if( auto w = write_file( unpacked_path, *unpacked ); !w ) {
		std::println( stderr, "Error writing output file: {}", w.error( ) );
		return 1;
	}
	std::println( "Unpacked file written to \"{}\"", unpacked_path.string( ) );
	return 0;
}
