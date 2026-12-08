#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "types.h"

namespace vmp {

	struct section_info_t {
		std::string   name;
		std::uint32_t virtual_size;
		std::uint32_t virtual_address;
		std::uint32_t size_of_raw_data;
		std::uint32_t pointer_to_raw_data;
		std::uint32_t characteristics;
	};

	struct data_directory_t {
		std::uint32_t virtual_address;
		std::uint32_t size;
	};

	struct import_entry_t {
		std::string library_name;
	};

	struct pe_file_t {
	public:
		bytes         data;

	public:
		bool          is_64{ };
		std::uint32_t size_of_image{ };
		std::uint32_t size_of_headers{ };
		std::uint32_t entry_point_rva{ };
		std::size_t   nt_headers_offset{ };

	public:
		std::vector< section_info_t >                    sections;
		std::vector< import_entry_t >                    imports;
		std::array< data_directory_t, k_num_data_dirs >  data_directories{ };
	};

	struct packer_info_t {
		std::uint32_t src;
		std::uint32_t dst;
	};

	[[nodiscard]] result< pe_file_t >           parse_pe                ( bytes raw );
	[[nodiscard]] result< std::uint32_t >       rva_to_raw              ( const pe_file_t& pe, std::uint32_t rva );
	void                                        parse_imports           ( pe_file_t& pe );

	[[nodiscard]] bool                          is_net_assembly         ( const pe_file_t& pe ) noexcept;
	[[nodiscard]] std::optional< std::size_t >  section_by_dir          ( const pe_file_t& pe, std::size_t dir, std::string_view fallback_name );

	[[nodiscard]] std::optional< std::size_t >  get_relocs_section      ( const pe_file_t& pe );
	[[nodiscard]] std::optional< std::size_t >  get_resource_section    ( const pe_file_t& pe );
	[[nodiscard]] std::optional< std::size_t >  get_entry_point_section ( const pe_file_t& pe );

	[[nodiscard]] bool                          has_section_named       ( const pe_file_t& pe, std::string_view name ) noexcept;
	[[nodiscard]] std::string                   section_collision       ( const pe_file_t& pe, std::string_view suffix1, std::string_view suffix2 );

	// Lists the sections whose contents the packer moved into LZMA blocks: they
	// keep their headers but carry no raw data. Uninitialised sections are
	// skipped, since there was never anything to compress.
	[[nodiscard]] std::vector< section_info_t > packed_sections         ( const pe_file_t& pe );

	[[nodiscard]] std::string_view              section_name_at         ( const pe_file_t& pe, std::uint32_t rva ) noexcept;

}
