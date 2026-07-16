#include "includes.h"

namespace vmp {

	[[nodiscard]] result< bytes > unpack_pe( bytes original ) {
		auto pe_or = parse_pe( std::move( original ) );
		if( !pe_or ) return std::unexpected( "failed to parse packed PE: " + pe_or.error( ) );
		auto& pe = *pe_or;

		if( pe.size_of_headers > pe.data.size( ) )
			return std::unexpected( std::format( "sizeOfHeaders (0x{:X}) exceeds file size", pe.size_of_headers ) );

		bytes unpacked( pe.size_of_image );
		std::ranges::copy( pe.data | std::views::take( pe.size_of_headers ), unpacked.begin( ) );

		for( const auto& s : pe.sections ) {
			if( s.pointer_to_raw_data == 0 || s.size_of_raw_data == 0 ) continue;

			const auto src_end = s.pointer_to_raw_data + s.size_of_raw_data;
			const auto dst_end = s.virtual_address     + s.size_of_raw_data;

			if( src_end > pe.data.size( ) || dst_end > unpacked.size( ) ) {
				std::println( "  Warning: section \"{}\" raw data out of bounds, skipping", s.name );
				continue;
			}

			std::ranges::copy(
				byte_view{ pe.data.data( ) + s.pointer_to_raw_data, s.size_of_raw_data },
				unpacked.begin( ) + s.virtual_address );
		}

		byte_span         unpacked_span{ unpacked };
		const std::size_t fh_off             = pe.nt_headers_offset + 4;
		const auto        size_of_opt_header = read_le< std::uint16_t >( byte_view{ unpacked }, fh_off + 16 );
		const std::size_t sections_off       = fh_off + 20 + size_of_opt_header;

		for( std::size_t i = 0; i < pe.sections.size( ); ++i ) {
			const auto&       s     = pe.sections[ i ];
			const std::size_t s_off = sections_off + i * 40;
			write_le< std::uint32_t >( unpacked_span, s_off + 20, s.virtual_address );
			if( s.virtual_size > 0 ) write_le< std::uint32_t >( unpacked_span, s_off + 16, s.virtual_size );
		}

		bytes rva_pattern;
		for( const auto& s : pe.sections ) {
			const bool virtual_only = ( s.size_of_raw_data == 0 && s.pointer_to_raw_data == 0 );
			const bool not_uninit   = ( s.characteristics & k_section_cnt_uninit_data ) == 0;
			if( !virtual_only || !not_uninit ) continue;

			for( int k = 0; k < 4; ++k ) rva_pattern.push_back( b( 0xFF ) );

			std::array< std::byte, 4 > va_bytes{ };
			write_le< std::uint32_t >( va_bytes, 0, s.virtual_address );
			for( auto by : va_bytes ) rva_pattern.push_back( by );
		}

		if( rva_pattern.empty( ) ) {
			std::println( "  No virtual-only sections found; no LZMA blocks to decompress." );
			return unpacked;
		}

		auto match = find_pattern( pe.data, rva_pattern );
		if( !match )    return std::unexpected( "could not locate PACKER_INFO RVA pattern in packed PE" );
		if( *match < 8 ) return std::unexpected( "PACKER_INFO[0] would be before the start of the file" );

		const std::size_t pi_base    = *match - 8;
		const std::size_t num_blocks = rva_pattern.size( ) / 8;

		byte_view          raw{ pe.data };
		const packer_info_t props_info{
			.src = read_le< std::uint32_t >( raw, pi_base ),
			.dst = read_le< std::uint32_t >( raw, pi_base + 4 ),
		};

		auto props_raw_off = rva_to_raw( pe, props_info.src );
		if( !props_raw_off ) return std::unexpected( std::format( "failed to resolve LZMA props RVA 0x{:X}: {}", props_info.src, props_raw_off.error( ) ) );
		if( *props_raw_off + k_lzma_props_size > pe.data.size( ) )
			return std::unexpected( std::format( "LZMA props at 0x{:X} extend past end of file", *props_raw_off ) );

		byte_view lzma_props{ pe.data.data( ) + *props_raw_off, k_lzma_props_size };
		{
			std::string hex;
			for( auto by : lzma_props ) hex += std::format( "{:02X}", u8( by ) );
			std::println( "LZMA props: {} (from RVA 0x{:X})", hex, props_info.src );
		}

		for( std::size_t i = 1; i <= num_blocks; ++i ) {
			const std::size_t entry_off = pi_base + i * 8;
			if( entry_off + 8 > pe.data.size( ) )
				return std::unexpected( std::format( "PACKER_INFO[{}] is out of file bounds", i ) );

			const packer_info_t entry{
				.src = read_le< std::uint32_t >( raw, entry_off ),
				.dst = read_le< std::uint32_t >( raw, entry_off + 4 ),
			};

			auto comp_raw_off = rva_to_raw( pe, entry.src );
			if( !comp_raw_off )                 return std::unexpected( std::format( "block {}: failed to resolve compressed data RVA 0x{:X}: {}", i, entry.src, comp_raw_off.error( ) ) );
			if( entry.dst >= unpacked.size( ) ) return std::unexpected( std::format( "block {}: destination RVA 0x{:X} is outside unpacked image", i, entry.dst ) );

			byte_view compressed{ pe.data.data( ) + *comp_raw_off, pe.data.size( ) - *comp_raw_off };
			auto      decompressed = decompress_lzma( lzma_props, compressed );
			if( !decompressed ) return std::unexpected( std::format( "block {}: LZMA decompression failed: {}", i, decompressed.error( ) ) );

			const std::size_t dst_off   = entry.dst;
			std::size_t       copy_len  = decompressed->size( );
			const std::size_t available = unpacked.size( ) - dst_off;
			if( copy_len > available ) copy_len = available;

			std::ranges::copy_n( decompressed->begin( ), static_cast< std::ptrdiff_t >( copy_len ), unpacked.begin( ) + dst_off );

			std::println( "  Block {}: SrcRVA=0x{:08X} DstRVA=0x{:08X} DecompressedSize={}",
			              i, entry.src, entry.dst, decompressed->size( ) );
		}

		return unpacked;
	}

}
