#pragma once

#include <optional>
#include <vector>

#include "types.h"
#include "pe.h"

namespace vmp {

	struct packer_locate_t {
		bool                         legacy{ };
		bool                         v39{ };
		bool                         content{ };  // 3.12+: no table in the image, matched by LZMA stream size
		std::size_t                  pi_base{ };
		bytes                        props;   // 5 bytes; from the image for legacy, k_default_lzma_props for v39/content
		std::vector< packer_info_t > entries;
	};

	// Matches the older table of 8-byte {Src,Dst} entries by anchoring on the
	// destination RVAs, which are just the packed sections' addresses.
	// PACKER_INFO[0] is not a block: it points at the 5 LZMA property bytes.
	// Returns the offset of the first block entry.
	[[nodiscard]] std::optional< packer_locate_t > find_packer_info_legacy( const pe_file_t& pe, const std::vector< section_info_t >& dests );

	// Locates the encrypted table used from 3.9 on. Entries are still 8 bytes,
	// but the destination is stored as Dst^key, where the loader rotates key left
	// by 7 bits before each entry. Recovers the key by seeding it from entry 0
	// against each candidate section and requiring every remaining entry to
	// decrypt to a distinct packed section (a permutation check), then confirms
	// each block decodes.
	[[nodiscard]] std::optional< packer_locate_t > find_packer_info_v39   ( const pe_file_t& pe, const std::vector< section_info_t >& dests );

	// 3.12+: the loader no longer exposes a readable PACKER_INFO — the (Src,Dst)
	// pairs are embedded in the VM bytecode. We rebuild the table statically by
	// enumerating every EOF-terminated LZMA stream in the stub section (stock
	// props) and matching each to the packed section whose virtual size it is
	// closest to. Produces entries = {Src_RVA, Dst_RVA} the same way as the
	// other locators, so unpack_pe can consume it unchanged.
	[[nodiscard]] std::optional< packer_locate_t > find_packer_info_content( const pe_file_t& pe, const std::vector< section_info_t >& dests );

	// Tries legacy, then v3.9+, then 3.12+ content-match.
	[[nodiscard]] result< packer_locate_t >        locate_packer_info     ( const pe_file_t& pe, const std::vector< section_info_t >& dests );

	[[nodiscard]] result< bytes >                  unpack_pe              ( bytes original, const packer_locate_t* preloc = nullptr );

}
