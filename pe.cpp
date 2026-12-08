#include "includes.h"

namespace vmp {

	[[nodiscard]] result< pe_file_t > parse_pe( bytes raw ) {
		if( raw.size( ) < 64 ) return std::unexpected( "file too small to be a PE" );

		byte_view view{ raw };

		if( read_le< std::uint16_t >( view, 0 ) != k_dos_signature )
			return std::unexpected( "invalid DOS signature" );

		const auto lfanew = static_cast< std::int32_t >( read_le< std::uint32_t >( view, 60 ) );
		if( lfanew < 0 || static_cast< std::size_t >( lfanew ) + 24 > raw.size( ) )
			return std::unexpected( std::format( "NT headers offset 0x{:X} is out of file bounds", lfanew ) );

		if( read_le< std::uint32_t >( view, static_cast< std::size_t >( lfanew ) ) != k_nt_signature )
			return std::unexpected( "invalid NT signature" );

		pe_file_t pe;
		pe.nt_headers_offset = static_cast< std::size_t >( lfanew );
		pe.data              = std::move( raw );
		view                 = byte_view{ pe.data };

		const std::size_t fh_off             = pe.nt_headers_offset + 4;
		const auto        num_sections       = read_le< std::uint16_t >( view, fh_off + 2 );
		const auto        size_of_opt_header = read_le< std::uint16_t >( view, fh_off + 16 );
		const std::size_t oh_off             = fh_off + 20;

		if( oh_off + 2 > pe.data.size( ) )
			return std::unexpected( "optional header is out of file bounds" );

		const auto magic   = read_le< std::uint16_t >( view, oh_off );
		pe.is_64           = ( magic == k_pe32_plus_magic );
		pe.entry_point_rva = read_le< std::uint32_t >( view, oh_off + 16 );
		pe.size_of_image   = read_le< std::uint32_t >( view, oh_off + 56 );
		pe.size_of_headers = read_le< std::uint32_t >( view, oh_off + 60 );

		const std::size_t num_dirs_off = pe.is_64 ? oh_off + 108 : oh_off + 92;
		const std::size_t dd_off       = pe.is_64 ? oh_off + 112 : oh_off + 96;
		const auto        num_dirs     = read_le< std::uint32_t >( view, num_dirs_off );

		for( std::size_t i = 0; i < k_num_data_dirs && i < num_dirs; ++i ) {
			const std::size_t entry = dd_off + i * 8;
			if( entry + 8 > pe.data.size( ) ) break;
			pe.data_directories[ i ].virtual_address = read_le< std::uint32_t >( view, entry );
			pe.data_directories[ i ].size            = read_le< std::uint32_t >( view, entry + 4 );
		}

		const std::size_t sections_off = oh_off + size_of_opt_header;
		pe.sections.reserve( num_sections );

		for( std::size_t i = 0; i < num_sections; ++i ) {
			const std::size_t s_off = sections_off + i * 40;
			if( s_off + 40 > pe.data.size( ) )
				return std::unexpected( std::format( "section header {} is out of file bounds", i ) );

			std::string name;
			name.reserve( 8 );
			for( std::size_t k = 0; k < 8; ++k ) {
				const auto c = u8( pe.data[ s_off + k ] );
				if( c == 0 ) break;
				name.push_back( static_cast< char >( c ) );
			}

			pe.sections.push_back( {
				.name                = std::move( name ),
				.virtual_size        = read_le< std::uint32_t >( view, s_off + 8 ),
				.virtual_address     = read_le< std::uint32_t >( view, s_off + 12 ),
				.size_of_raw_data    = read_le< std::uint32_t >( view, s_off + 16 ),
				.pointer_to_raw_data = read_le< std::uint32_t >( view, s_off + 20 ),
				.characteristics     = read_le< std::uint32_t >( view, s_off + 36 ),
			} );
		}
		return pe;
	}

	[[nodiscard]] result< std::uint32_t > rva_to_raw( const pe_file_t& pe, std::uint32_t rva ) {
		if( rva < pe.size_of_headers ) {
			if( rva >= pe.data.size( ) )
				return std::unexpected( std::format( "header RVA 0x{:X} is out of file bounds", rva ) );
			return rva;
		}

		for( const auto& s : pe.sections ) {
			if( rva < s.virtual_address || rva >= s.virtual_address + s.virtual_size ) continue;

			if( s.pointer_to_raw_data == 0 )
				return std::unexpected( std::format( "RVA 0x{:X} is in section \"{}\" which has no raw data", rva, s.name ) );

			const std::uint32_t offset_in_section = rva - s.virtual_address;
			if( offset_in_section >= s.size_of_raw_data )
				return std::unexpected( std::format( "RVA 0x{:X} is in the virtual-only (BSS) part of section \"{}\"", rva, s.name ) );

			const std::uint32_t raw = s.pointer_to_raw_data + offset_in_section;
			if( raw >= pe.data.size( ) )
				return std::unexpected( std::format( "computed raw offset 0x{:X} for RVA 0x{:X} is out of file bounds", raw, rva ) );
			return raw;
		}
		return std::unexpected( std::format( "RVA 0x{:X} was not found in any section", rva ) );
	}

	void parse_imports( pe_file_t& pe ) {
		const auto import_dir_rva = pe.data_directories[ k_dir_import ].virtual_address;
		if( import_dir_rva == 0 ) return;

		auto import_raw_off = rva_to_raw( pe, import_dir_rva );
		if( !import_raw_off ) return;

		byte_view   view{ pe.data };
		std::size_t off = *import_raw_off;

		while( off + 20 <= pe.data.size( ) ) {
			const auto name_rva = read_le< std::uint32_t >( view, off + 12 );
			if( name_rva == 0 ) break;

			auto name_off = rva_to_raw( pe, name_rva );
			if( !name_off ) { off += 20; continue; }

			std::string lib;
			for( std::size_t i = *name_off; i < pe.data.size( ); ++i ) {
				const auto c = u8( pe.data[ i ] );
				if( c == 0 ) break;
				lib.push_back( static_cast< char >( c ) );
			}

			if( !lib.empty( ) ) pe.imports.push_back( { std::move( lib ) } );
			off += 20;
		}
	}

	[[nodiscard]] bool is_net_assembly( const pe_file_t& pe ) noexcept {
		const auto& dd = pe.data_directories[ k_dir_clr ];
		return dd.virtual_address != 0 && dd.size > 0;
	}

	[[nodiscard]] std::optional< std::size_t > section_by_dir( const pe_file_t& pe, std::size_t dir, std::string_view fallback_name ) {
		for( std::size_t i = 0; i < pe.sections.size( ); ++i ) {
			if( pe.sections[ i ].name == fallback_name ) return i;
		}

		const auto rva = pe.data_directories[ dir ].virtual_address;
		if( rva == 0 ) return std::nullopt;

		for( std::size_t i = 0; i < pe.sections.size( ); ++i ) {
			const auto& s = pe.sections[ i ];
			if( rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size ) return i;
		}
		return std::nullopt;
	}

	[[nodiscard]] std::optional< std::size_t > get_relocs_section  ( const pe_file_t& pe ) { return section_by_dir( pe, k_dir_base_reloc, ".reloc" ); }
	[[nodiscard]] std::optional< std::size_t > get_resource_section( const pe_file_t& pe ) { return section_by_dir( pe, k_dir_resource,   ".rsrc"  ); }

	[[nodiscard]] std::optional< std::size_t > get_entry_point_section( const pe_file_t& pe ) {
		const auto ep = pe.entry_point_rva;
		for( std::size_t i = 0; i < pe.sections.size( ); ++i ) {
			const auto& s = pe.sections[ i ];
			if( ep >= s.virtual_address && ep < s.virtual_address + s.virtual_size ) return i;
		}
		return std::nullopt;
	}

	[[nodiscard]] bool has_section_named( const pe_file_t& pe, std::string_view name ) noexcept {
		return std::ranges::any_of( pe.sections, [ & ]( const auto& s ){ return s.name == name; } );
	}

	[[nodiscard]] std::string section_collision( const pe_file_t& pe, std::string_view suffix1, std::string_view suffix2 ) {
		for( const auto& s : pe.sections ) {
			if( !s.name.ends_with( suffix1 ) ) continue;

			std::string base = s.name.substr( 0, s.name.size( ) - suffix1.size( ) );
			if( has_section_named( pe, base + std::string{ suffix2 } ) ) return base;
		}
		return { };
	}

	[[nodiscard]] std::vector< section_info_t > packed_sections( const pe_file_t& pe ) {
		std::vector< section_info_t > out;
		for( const auto& s : pe.sections ) {
			const bool virtual_only = ( s.size_of_raw_data == 0 && s.pointer_to_raw_data == 0 );
			const bool not_uninit   = ( s.characteristics & k_section_cnt_uninit_data ) == 0;
			if( virtual_only && not_uninit ) out.push_back( s );
		}
		return out;
	}

	[[nodiscard]] std::string_view section_name_at( const pe_file_t& pe, std::uint32_t rva ) noexcept {
		for( const auto& s : pe.sections ) {
			if( rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size ) return s.name;
		}
		return "?";
	}

}
