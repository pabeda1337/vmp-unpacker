#include "includes.h"

namespace vmp {

	[[nodiscard]] std::string vmp_result_t::to_string( ) const {
		if( !detected ) return "VMProtect: Not detected";

		std::string out = "VMProtect";
		if( !version.empty( ) ) out += " v" + version;
		if( !options.empty( ) ) out += " [" + options + "]";
		return out;
	}

	[[nodiscard]] static int get_instruction_length( byte_view data ) noexcept {
		if( data.size( ) < 2 ) return 1;

		const auto opcode = u8( data[ 0 ] );

		if( opcode == 0x0F && data.size( ) >= 2 ) {
			const auto modrm = u8( data[ 1 ] );
			return ( ( modrm & 0xC0 ) == 0xC0 ) ? 2 : 3;
		}

		const auto modrm = u8( data[ 1 ] );
		switch( ( modrm >> 6 ) & 3 ) {
		case 0:
			if( ( modrm & 7 ) == 5 ) return 6;
			if( ( modrm & 7 ) == 4 ) return 3;
			return 2;
		case 1: return ( ( modrm & 7 ) == 4 ) ? 4 : 3;
		case 2: return ( ( modrm & 7 ) == 4 ) ? 7 : 6;
		case 3: return 2;
		}
		return 2;
	}

	[[nodiscard]] static int analyze_vm_instruction( byte_view data, int& vm_ops ) noexcept {
		if( data.size( ) < 2 ) return 0;

		const auto opcode = u8( data[ 0 ] );

		switch( opcode ) {
		case 0x9C: case 0x9D: case 0x60: case 0x61:
		case 0xF8: case 0xF9: case 0xF5:
			++vm_ops; return 1;

		case 0xF6: case 0xF7: {
			const auto modrm = u8( data[ 1 ] );
			const auto reg   = ( modrm >> 3 ) & 7;
			if( reg == 2 || reg == 3 ) ++vm_ops;
			return get_instruction_length( data );
		}

		case 0xD0: case 0xD1: case 0xD2: case 0xD3:
		case 0x30: case 0x31: case 0x32: case 0x33:
			++vm_ops; return get_instruction_length( data );

		case 0x0F: {
			const auto second = u8( data[ 1 ] );
			switch( second ) {
			case 0x31:                                                   ++vm_ops; return 2;
			case 0xA3: case 0xAB: case 0xB3: case 0xBB: case 0xBC: case 0xBD:
			                                                             ++vm_ops; return get_instruction_length( data );
			case 0xC8: case 0xC9: case 0xCA: case 0xCB:
			case 0xCC: case 0xCD: case 0xCE: case 0xCF:                  ++vm_ops; return 2;
			default:                                                     return 0;
			}
		}
		default: return 0;
		}
	}

	[[nodiscard]] vmp_result_t detect_by_vmp_sections( const pe_file_t& pe ) {
		vmp_result_t r;
		if( pe.sections.empty( ) ) return r;

		const auto reloc    = get_relocs_section  ( pe );
		const auto resource = get_resource_section( pe );

		std::string last_name;
		for( std::ptrdiff_t i = static_cast< std::ptrdiff_t >( pe.sections.size( ) ) - 1; i >= 0; --i ) {
			if( reloc    && static_cast< std::size_t >( i ) == *reloc )    continue;
			if( resource && static_cast< std::size_t >( i ) == *resource ) continue;

			last_name = pe.sections[ i ].name;
			if( last_name.empty( ) ) break;

			const auto ends_with_digit = [ & ]( char d ) { return !last_name.empty( ) && last_name.back( ) == d; };

			if( i > 0 && last_name == ".vmp0" ) {
				r.detected = true;
			}
			else if( i > 1 && ends_with_digit( '1' ) ) {
				auto base = section_collision( pe, "0", "1" );
				if( !base.empty( ) && has_section_named( pe, base + "1" ) ) r.detected = true;
			}
			else if( i > 2 && ends_with_digit( '2' ) ) {
				auto base = section_collision( pe, "1", "2" );
				if( !base.empty( ) && has_section_named( pe, base + "1" ) && has_section_named( pe, base + "0" ) ) r.detected = true;
			}
			else if( i > 3 && ends_with_digit( '3' ) ) {
				auto base = section_collision( pe, "2", "3" );
				if( !base.empty( ) && has_section_named( pe, base + "2" ) && has_section_named( pe, base + "1" ) && has_section_named( pe, base + "0" ) ) r.detected = true;
			}
			break;
		}

		if( r.detected ) {
			r.version = pe.is_64 ? "2.XX-3.XX" : "1.X-3.XX";
			if( !last_name.empty( ) && last_name.back( ) == '0' ) r.options = "Min protection";
		}
		return r;
	}

	[[nodiscard]] vmp_result_t detect_by_section_characteristics( const pe_file_t& pe ) {
		static constexpr std::array< std::uint32_t, 5 > vmp_chars{
			0x60000060, 0xE0000060, 0xE0000040, 0x68000060, 0xE2000060,
		};

		for( const auto& s : pe.sections ) {
			for( auto ch : vmp_chars ) {
				if( s.characteristics == ch && s.name.starts_with( ".vmp" ) )
					return { .detected = true, .version = "1.X-3.XX" };
			}
		}

		auto base = section_collision( pe, "0", "1" );
		if( base.empty( ) ) return { };

		for( int i = 0; i <= 2; ++i ) {
			const auto name = std::format( "{}{}", base, i );
			if( !has_section_named( pe, name ) ) continue;

			for( const auto& s : pe.sections ) {
				if( s.name != name ) continue;
				for( auto ch : vmp_chars ) {
					if( s.characteristics == ch ) return { .detected = true, .version = "1.X-3.XX" };
				}
			}
		}
		return { };
	}

	[[nodiscard]] vmp_result_t detect_by_entry_point( const pe_file_t& pe ) {
		struct ep_signature_t { std::string_view pattern; std::string_view version; std::string_view options; };
		static const std::array< ep_signature_t, 9 > sigs{ {
			{ "68 ?? ?? ?? ?? E9",                                                                                                                    "1.60-2.05", "" },
			{ "68 ?? ?? ?? ?? E8",                                                                                                                    "1.60-2.05", "" },
			{ "54 C7 04 24 ?? ?? ?? ?? 9C 60 C7 44 24 ?? ?? ?? ?? ?? C6 44 24 ?? ?? 88 74 24 ?? 60",                                                  "2.06",      "" },
			{ "E8 $$ $$ $$ $$ E9 $$ $$ $$ $$ 88 04 24 88 1C 24 C7 04 24 ?? ?? ?? ?? 9C E8",                                                           "2.07",      "" },
			{ "9C E8 $$ $$ $$ $$ E8 $$ $$ $$ $$ C7 44 24 ?? ?? ?? ?? ?? E9 $$ $$ $$ $$ E8 $$ $$ $$ $$ C7 44 24 ?? ?? ?? ?? ?? 52 60 68",              "2.12-2.13", "" },
			{ "9C 9C C7 44 24 ?? ?? ?? ?? ?? 9C C7 44 24 ?? ?? ?? ?? ?? 9C 52 8D 64 24 ?? E9",                                                        "2.12-2.13", "" },
			{ "68 ?? ?? ?? ?? E8 $$ $$ $$ $$ 41 57 41 50 44 8A C3 50 41 0F 96 C0 57 41 51 48 C7 C7",                                                  "3.0X",      "" },
			{ "9C E9",                                                                                                                                "2.X",       "" },
			{ "9C FF",                                                                                                                                "2.X",       "" },
		} };

		auto ep_off = rva_to_raw( pe, pe.entry_point_rva );
		if( !ep_off ) return { };
		if( *ep_off + 20 > pe.data.size( ) ) return { };

		for( const auto& s : sigs ) {
			auto pat = parse_hex_pattern( s.pattern, true );
			if( matches_at( pe.data, pat, *ep_off ) ) {
				return { .detected = true, .version = std::string{ s.version }, .options = std::string{ s.options } };
			}
		}
		return { };
	}

	[[nodiscard]] vmp_result_t detect_by_deep_scan( const pe_file_t& pe ) {
		auto ep_off = rva_to_raw( pe, pe.entry_point_rva );
		if( !ep_off ) return { };
		if( *ep_off + 1000 > pe.data.size( ) ) return { };

		int         vm_ops              = 0;
		int         instruction_count   = 0;
		auto        offset              = *ep_off;
		bool        found_fresh_exit    = false;

		while( instruction_count < 1000 && offset < pe.data.size( ) - 15 ) {
			const auto opcode = u8( pe.data[ offset ] );

			if( offset + 6 < pe.data.size( ) && opcode == 0x8B && offset + 2 < pe.data.size( ) ) {
				const auto modrm = u8( pe.data[ offset + 1 ] );
				const auto sib   = u8( pe.data[ offset + 2 ] );
				if( ( modrm == 0x14 || modrm == 0x1C || modrm == 0x0C ) && sib == 0x85 ) break;
			}

			if( opcode == 0xC3 || opcode == 0xC2 ) {
				if( instruction_count < 200 ) found_fresh_exit = true;
				break;
			}

			if( opcode == 0xFF && offset + 1 < pe.data.size( ) ) {
				const auto modrm = u8( pe.data[ offset + 1 ] );
				const auto reg   = ( modrm >> 3 ) & 7;
				if( reg == 4 && ( modrm & 0xC0 ) == 0xC0 ) { found_fresh_exit = true; break; }
				if( reg == 2 ) break;
			}

			const int size = analyze_vm_instruction( { pe.data.data( ) + offset, pe.data.size( ) - offset }, vm_ops );
			offset += ( size > 0 ) ? static_cast< std::size_t >( size ) : 1;
			++instruction_count;
		}

		if( vm_ops > 10 && instruction_count < 200 ) {
			return { .detected = true, .version = found_fresh_exit ? "new" : "old", .options = "DS" };
		}
		return { };
	}

	[[nodiscard]] bool detect_vmp2_heuristic( const pe_file_t& pe ) {
		const auto n = pe.sections.size( );
		if( n <= 7 ) return false;

		int        n_count = 5;
		const auto rsrc    = get_resource_section( pe );
		const auto reloc   = get_relocs_section  ( pe );

		if( rsrc  && *rsrc  > n - static_cast< std::size_t >( n_count ) ) ++n_count;
		if( reloc && *reloc > n - static_cast< std::size_t >( n_count ) ) ++n_count;

		int                          detect_count = 0;
		std::optional< std::size_t > last_vmp_section;

		for( std::size_t i = n - static_cast< std::size_t >( n_count ); i < n; ++i ) {
			if( rsrc  && i == *rsrc  ) continue;
			if( reloc && i == *reloc ) continue;

			const auto& s = pe.sections[ i ];
			if( s.size_of_raw_data == 0 && s.pointer_to_raw_data == 0 ) ++detect_count;
			if( s.size_of_raw_data != 0 && s.pointer_to_raw_data != 0 ) last_vmp_section = i;
		}

		if( detect_count < 3 || !last_vmp_section ) return false;
		if( get_entry_point_section( pe ) != last_vmp_section ) return false;

		const auto& s   = pe.sections[ *last_vmp_section ];
		const auto  end = s.pointer_to_raw_data + s.size_of_raw_data;
		if( end > pe.data.size( ) ) return false;

		byte_view section_data{ pe.data.data( ) + s.pointer_to_raw_data, s.size_of_raw_data };

		if( s.characteristics == 0xE0000060 && calculate_entropy( section_data ) > 7.6 ) return true;

		if( ( s.characteristics & 0x20000000 ) != 0 ) {
			static constexpr std::array< std::byte, 3 > sig{ b( 0x9C ), b( 0x8D ), b( 0x64 ) };
			int         count = 0;
			std::size_t i     = 0;
			while( i + sig.size( ) <= section_data.size( ) ) {
				auto idx = find_pattern( section_data.subspan( i ), sig );
				if( !idx ) break;
				if( ++count >= 2 ) return true;
				i += *idx + sig.size( );
			}
		}
		return false;
	}

	[[nodiscard]] vmp_result_t detect_vmp310( const pe_file_t& pe ) {
		auto ep_idx = get_entry_point_section( pe );
		if( !ep_idx || *ep_idx < 1 ) return { };

		const auto& stub = pe.sections[ *ep_idx ];
		constexpr std::uint32_t exec_read = k_section_mem_execute | k_section_mem_read;
		if( ( stub.characteristics & exec_read ) != exec_read || stub.size_of_raw_data == 0 ) return { };

		int packed = 0;
		for( std::size_t i = 0; i < *ep_idx; ++i ) {
			const auto& s = pe.sections[ i ];
			if( s.size_of_raw_data == 0 && s.pointer_to_raw_data == 0 &&
			    ( s.characteristics & k_section_cnt_uninit_data ) == 0 ) {
				++packed;
			}
		}
		if( packed < 3 ) return { };

		const auto end = stub.pointer_to_raw_data + stub.size_of_raw_data;
		if( end > pe.data.size( ) ) return { };
		byte_view stub_data{ pe.data.data( ) + stub.pointer_to_raw_data, stub.size_of_raw_data };
		if( calculate_entropy( stub_data ) < 7.0 ) return { };

		return { .detected = true, .version = "3.10+" };
	}

	[[nodiscard]] static bool version_needs_layout_refine( std::string_view v ) noexcept {
		return v.empty( ) || v == "2.X" || v == "2.XX-3.XX" || v == "1.X-3.XX" || v == "old" || v == "new";
	}

	[[nodiscard]] vmp_result_t refine_version_by_packer_layout( const pe_file_t& pe, vmp_result_t result, const packer_locate_t& loc ) {
		if( !result.detected || !version_needs_layout_refine( result.version ) ) return result;

		if( loc.content ) {
			result.version = "3.12+";
			return result;
		}
		if( loc.v39 ) {
			if( auto v = detect_vmp310( pe ); v.detected ) result.version = v.version;
			else                                           result.version = "3.9+";
		}
		return result;
	}

	[[nodiscard]] static vmp_result_t check_packed_variant( const pe_file_t& pe, vmp_result_t r ) {
		int kernel32 = 0;
		for( const auto& imp : pe.imports ) {
			const auto ci_equal = [ ]( char a, char b ) {
				return std::tolower( static_cast< unsigned char >( a ) ) ==
				       std::tolower( static_cast< unsigned char >( b ) );
			};
			if( std::ranges::equal( imp.library_name, std::string_view{ "KERNEL32.dll" }, ci_equal ) ) {
				++kernel32;
			}
			if( kernel32 < 2 ) continue;

			if( pe.is_64 ) {
				auto pat = parse_hex_pattern(
					"4D 5A ?? 00 ?? 00 00 00 04 00 ?? 00 FF FF 00 00 "
					"B8 00 00 00 00 00 00 00 40 00 ?? 00 00 00 00 00 "
					"00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
					"00 00 00 00 00 00 00 00 00 00 00 00 80 00 00 00 "
					"?? ?? ?? 0E ?? B4 09 CD 21 B8 01 4C CD" );

				if( pe.data.size( ) >= pat.size( ) && matches_at( pe.data, pat, 0 ) ) {
					r.detected = true;
					if( !r.options.empty( ) ) r.options += ", ";
					r.options += "Packed";
				}
			}
			break;
		}
		return r;
	}

	[[nodiscard]] vmp_result_t detect_vmprotect( const pe_file_t& pe ) {
		if( is_net_assembly( pe ) ) return { };

		auto r = detect_by_vmp_sections( pe );
		// 3.10+ shape is structurally unambiguous (stub entropy, N virtual-only
		// predecessors) — check it before the entry-point pattern match, which
		// can false-positive on that family (e.g. the first few stub bytes may
		// coincidentally match a legacy "push imm32; jmp/call" prologue).
		if( !r.detected ) r = detect_vmp310                    ( pe );
		if( !r.detected ) r = detect_by_entry_point            ( pe );
		if( !r.detected ) r = detect_by_section_characteristics( pe );
		if( !r.detected && detect_vmp2_heuristic( pe ) )        { r.detected = true; r.version = "2.X"; }
		if( !r.detected ) r = detect_by_deep_scan              ( pe );

		r = check_packed_variant( pe, std::move( r ) );

		if( r.detected && pe.sections.size( ) < 3 )                                                   r.detected = false;
		else if( r.detected && pe.sections.size( ) == 3 && pe.sections[ 0 ].size_of_raw_data == 0 )   r.detected = false;

		return r;
	}

	[[nodiscard]] vmp_result_t detect_vmprotect( bytes data ) {
		auto pe_or = parse_pe( std::move( data ) );
		if( !pe_or ) return { };
		parse_imports( *pe_or );
		return detect_vmprotect( *pe_or );
	}

}
