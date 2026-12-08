#include "includes.h"

#include <unordered_map>
#include <unordered_set>

namespace vmp {

	[[nodiscard]] std::optional< packer_locate_t > find_packer_info_legacy( const pe_file_t& pe, const std::vector< section_info_t >& dests ) {
		bytes rva_pattern;
		for( const auto& s : dests ) {
			for( int k = 0; k < 4; ++k ) rva_pattern.push_back( b( 0xFF ) );

			std::array< std::byte, 4 > va_bytes{ };
			write_le< std::uint32_t >( va_bytes, 0, s.virtual_address );
			for( auto by : va_bytes ) rva_pattern.push_back( by );
		}

		auto match = find_pattern( pe.data, rva_pattern );
		if( !match || *match < 8 ) return std::nullopt;

		const std::size_t pi_base    = *match - 8;
		byte_view         raw{ pe.data };
		const auto        props_rva  = read_le< std::uint32_t >( raw, pi_base );

		auto props_raw_off = rva_to_raw( pe, props_rva );
		if( !props_raw_off ) return std::nullopt;
		if( *props_raw_off + k_lzma_props_size > pe.data.size( ) ) return std::nullopt;

		packer_locate_t loc;
		loc.legacy  = true;
		loc.pi_base = pi_base;
		loc.props.assign( pe.data.begin( ) + *props_raw_off,
		                  pe.data.begin( ) + *props_raw_off + k_lzma_props_size );

		for( std::size_t i = 0; i < dests.size( ); ++i ) {
			const std::size_t entry_off = pi_base + ( i + 1 ) * 8;
			if( entry_off + 8 > pe.data.size( ) ) return std::nullopt;
			loc.entries.push_back( {
				.src = read_le< std::uint32_t >( raw, entry_off ),
				.dst = read_le< std::uint32_t >( raw, entry_off + 4 ),
			} );
		}
		return loc;
	}

	[[nodiscard]] std::optional< packer_locate_t > find_packer_info_v39( const pe_file_t& pe, const std::vector< section_info_t >& dests ) {
		// A single entry carries too little structure to tell a real table from
		// a stray pointer. Real output always has the stub's own runtime block too.
		const std::size_t n = dests.size( );
		if( n < 2 ) return std::nullopt;

		std::unordered_set< std::uint32_t > is_dest;
		is_dest.reserve( n );
		for( const auto& s : dests ) is_dest.insert( s.virtual_address );

		byte_view         raw{ pe.data };
		const std::size_t data_sz = pe.data.size( );

		// A raw LZMA stream opens with the range coder's init byte, always zero.
		auto block_offset = [ & ]( std::size_t entry_off ) -> std::optional< std::uint32_t > {
			if( entry_off + 8 > data_sz ) return std::nullopt;
			auto r = rva_to_raw( pe, read_le< std::uint32_t >( raw, entry_off ) );
			if( !r ) return std::nullopt;
			if( u8( pe.data[ *r ] ) != 0 ) return std::nullopt;
			return *r;
		};

		const byte_view props_default{ k_default_lzma_props };

		if( 8 * n > data_sz ) return std::nullopt;
		for( std::size_t i = 0; i + 8 * n <= data_sz; ++i ) {
			bool plausible = true;
			for( std::size_t k = 0; k < n && plausible; ++k ) {
				plausible = block_offset( i + k * 8 ).has_value( );
			}
			if( !plausible ) continue;

			const std::uint32_t stored = read_le< std::uint32_t >( raw, i + 4 );
			for( const auto& seed : dests ) {
				const std::uint32_t key = stored ^ seed.virtual_address;

				std::vector< packer_info_t >        entries;
				std::unordered_set< std::uint32_t > seen;
				entries.reserve( n );
				seen   .reserve( n );
				for( std::size_t k = 0; k < n; ++k ) {
					const std::uint32_t enc = read_le< std::uint32_t >( raw, i + k * 8 + 4 );
					const std::uint32_t dst = enc ^ rol32( key, static_cast< unsigned >( 7 * k ) );
					if( !is_dest.contains( dst ) || seen.contains( dst ) ) break;
					seen.insert( dst );
					entries.push_back( {
						.src = read_le< std::uint32_t >( raw, i + k * 8 ),
						.dst = dst,
					} );
				}
				if( entries.size( ) != n ) continue;

				// Cheap insurance for short tables, where the permutation check
				// alone leaves some room: confirm every block really decodes.
				bool decodes = true;
				for( std::size_t k = 0; k < n && decodes; ++k ) {
					const auto raw_off = *block_offset( i + k * 8 );
					decodes = probe_lzma( props_default,
					                      byte_view{ pe.data.data( ) + raw_off, data_sz - raw_off } );
				}
				if( !decodes ) continue;

				packer_locate_t loc;
				loc.v39     = true;
				loc.pi_base = i;
				loc.props.assign( props_default.begin( ), props_default.end( ) );
				loc.entries = std::move( entries );
				return loc;
			}
		}
		return std::nullopt;
	}

	[[nodiscard]] std::optional< packer_locate_t > find_packer_info_content( const pe_file_t& pe, const std::vector< section_info_t >& dests ) {
		// Need a stub section: contains the entry point, executable, has raw data.
		auto ep_idx = get_entry_point_section( pe );
		if( !ep_idx ) return std::nullopt;
		const auto& stub = pe.sections[ *ep_idx ];
		if( stub.pointer_to_raw_data == 0 || stub.size_of_raw_data == 0 ) return std::nullopt;
		if( ( stub.characteristics & k_section_mem_execute ) == 0 )       return std::nullopt;

		const std::size_t stub_raw = stub.pointer_to_raw_data;
		const std::size_t stub_end = std::min< std::size_t >( stub_raw + stub.size_of_raw_data, pe.data.size( ) );
		if( stub_end <= stub_raw + 16 ) return std::nullopt;

		// Decompressed streams never exceed the largest packed VS by more than a
		// file-alignment page; cap generously so we reject blow-up candidates early.
		std::size_t max_vs = 0;
		for( const auto& d : dests ) if( d.virtual_size > max_vs ) max_vs = d.virtual_size;
		const std::size_t out_limit = max_vs + 0x4000;

		struct stream_t { std::uint32_t src_rva; std::size_t out_size; };
		std::vector< stream_t > streams;
		streams.reserve( dests.size( ) + 8 );

		const byte_view props_default{ k_default_lzma_props };

		for( std::size_t off = stub_raw; off + 8 < stub_end; ++off ) {
			if( u8( pe.data[ off ] ) != 0 ) continue;  // LZMA range-coder init byte

			bool eof = false;
			auto out = decompress_lzma(
				props_default,
				byte_view{ pe.data.data( ) + off, pe.data.size( ) - off },
				out_limit, &eof );
			if( !out || !eof || out->size( ) < 0x100 ) continue;

			streams.push_back( {
				.src_rva  = static_cast< std::uint32_t >( ( off - stub_raw ) + stub.virtual_address ),
				.out_size = out->size( ),
			} );
		}

		if( streams.size( ) < dests.size( ) ) return std::nullopt;

		// Greedy match: process sections largest-VS first so .PX2 etc. claim their
		// huge streams before any smaller ambiguous match can steal them.
		std::vector< section_info_t > dests_sorted{ dests };
		std::ranges::sort( dests_sorted, [ ]( const auto& a, const auto& b ) { return a.virtual_size > b.virtual_size; } );

		std::vector< char > used( streams.size( ), 0 );
		std::vector< packer_info_t > entries;
		entries.reserve( dests.size( ) );

		const auto diff_cost = [ ]( std::size_t s, std::size_t vs ) -> std::size_t {
			return ( s > vs ) ? ( s - vs ) : ( vs - s );
		};

		for( const auto& dest : dests_sorted ) {
			std::size_t best      = SIZE_MAX;
			std::size_t best_cost = SIZE_MAX;
			for( std::size_t i = 0; i < streams.size( ); ++i ) {
				if( used[ i ] ) continue;
				const std::size_t cost = diff_cost( streams[ i ].out_size, dest.virtual_size );
				if( cost < best_cost ) { best_cost = cost; best = i; }
			}
			if( best == SIZE_MAX ) return std::nullopt;
			used[ best ] = 1;
			entries.push_back( {
				.src = streams[ best ].src_rva,
				.dst = dest.virtual_address,
			} );
		}

		std::ranges::sort( entries, [ ]( const auto& a, const auto& b ) { return a.dst < b.dst; } );

		packer_locate_t loc;
		loc.content = true;
		loc.pi_base = 0;
		loc.props.assign( props_default.begin( ), props_default.end( ) );
		loc.entries = std::move( entries );
		return loc;
	}

	[[nodiscard]] result< packer_locate_t > locate_packer_info( const pe_file_t& pe, const std::vector< section_info_t >& dests ) {
		if( auto legacy  = find_packer_info_legacy ( pe, dests ) ) return std::move( *legacy  );
		if( auto v39     = find_packer_info_v39    ( pe, dests ) ) return std::move( *v39     );
		if( auto content = find_packer_info_content( pe, dests ) ) return std::move( *content );
		return std::unexpected( "could not locate PACKER_INFO in packed PE" );
	}

	[[nodiscard]] result< bytes > unpack_pe( bytes original, const packer_locate_t* preloc ) {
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

		const auto dests = packed_sections( pe );
		if( dests.empty( ) ) {
			std::println( "  No virtual-only sections found; no LZMA blocks to decompress." );
			return unpacked;
		}

		packer_locate_t loc;
		if( preloc ) {
			loc = *preloc;
		}
		else {
			auto l = locate_packer_info( pe, dests );
			if( !l ) return std::unexpected( l.error( ) );
			loc = std::move( *l );
		}

		{
			std::string hex;
			for( auto by : loc.props ) hex += std::format( "{:02X}", u8( by ) );
			if( loc.legacy ) {
				std::println( "PACKER_INFO at file offset 0x{:X}: {} plaintext {{Src,Dst}} entries, LZMA props {}",
				              loc.pi_base, loc.entries.size( ), hex );
			}
			else if( loc.v39 ) {
				std::println( "PACKER_INFO at file offset 0x{:X}: {} {{Src,Dst^key}} entries, implicit LZMA props {}",
				              loc.pi_base, loc.entries.size( ), hex );
			}
			else if( loc.content ) {
				std::println( "PACKER_INFO reconstructed by content-match: {} streams, implicit LZMA props {}",
				              loc.entries.size( ), hex );
			}
		}

		byte_view lzma_props{ loc.props };
		for( std::size_t i = 0; i < loc.entries.size( ); ++i ) {
			const auto& entry = loc.entries[ i ];

			auto comp_raw_off = rva_to_raw( pe, entry.src );
			if( !comp_raw_off )                 return std::unexpected( std::format( "block {}: failed to resolve compressed data RVA 0x{:X}: {}", i, entry.src, comp_raw_off.error( ) ) );
			if( entry.dst >= unpacked.size( ) ) return std::unexpected( std::format( "block {}: destination RVA 0x{:X} is outside unpacked image", i, entry.dst ) );

			const std::size_t dst_off   = entry.dst;
			const std::size_t available = unpacked.size( ) - dst_off;

			byte_view compressed{ pe.data.data( ) + *comp_raw_off, pe.data.size( ) - *comp_raw_off };
			auto      decompressed = decompress_lzma( lzma_props, compressed, available );
			if( !decompressed ) return std::unexpected( std::format( "block {}: LZMA decompression failed: {}", i, decompressed.error( ) ) );

			std::size_t copy_len = decompressed->size( );
			if( copy_len > available ) copy_len = available;

			std::ranges::copy_n( decompressed->begin( ), static_cast< std::ptrdiff_t >( copy_len ), unpacked.begin( ) + dst_off );

			std::println( "  Block {} ({}): SrcRVA=0x{:08X} DstRVA=0x{:08X} DecompressedSize={}",
			              i, section_name_at( pe, entry.dst ), entry.src, entry.dst, decompressed->size( ) );
		}

		return unpacked;
	}

}
