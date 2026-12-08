#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace vmp {

	using bytes     = std::vector< std::byte >;
	using byte_view = std::span< const std::byte >;
	using byte_span = std::span< std::byte >;

	template< typename t >
	using result = std::expected< t, std::string >;

	inline constexpr std::uint16_t k_dos_signature    = 0x5A4D;
	inline constexpr std::uint32_t k_nt_signature     = 0x00004550;
	inline constexpr std::uint16_t k_pe32_magic       = 0x010B;
	inline constexpr std::uint16_t k_pe32_plus_magic  = 0x020B;

	inline constexpr std::uint32_t k_section_cnt_uninit_data = 0x00000080;
	inline constexpr std::uint32_t k_section_mem_execute     = 0x20000000;
	inline constexpr std::uint32_t k_section_mem_read        = 0x40000000;

	inline constexpr std::size_t k_dir_import     = 1;
	inline constexpr std::size_t k_dir_resource   = 2;
	inline constexpr std::size_t k_dir_base_reloc = 5;
	inline constexpr std::size_t k_dir_clr        = 14;
	inline constexpr std::size_t k_num_data_dirs  = 16;

	inline constexpr std::size_t k_lzma_props_size = 5;

	// From 3.10 on the LZMA properties are no longer stored in the image; the loader
	// carries the stock lc=3 lp=0 pb=2 settings. The dictionary size only bounds match
	// distances, so it has to be generous: 1MB already fails on VMProtect's own
	// runtime block, 64MB covers every sample.
	inline constexpr std::array< std::byte, k_lzma_props_size > k_default_lzma_props{
		std::byte{ 0x5D }, std::byte{ 0x00 }, std::byte{ 0x00 }, std::byte{ 0x00 }, std::byte{ 0x04 },
	};

	// How much of a block to decode when confirming a candidate PACKER_INFO.
	inline constexpr std::size_t k_lzma_probe_size = 512;

}
