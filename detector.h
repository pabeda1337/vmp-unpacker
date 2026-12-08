#pragma once

#include <string>

#include "types.h"
#include "pe.h"
#include "unpacker.h"

namespace vmp {

	struct vmp_result_t {
	public:
		bool        detected{ };
		std::string version;
		std::string options;

	public:
		[[nodiscard]] std::string to_string( ) const;
	};

	[[nodiscard]] vmp_result_t detect_by_vmp_sections            ( const pe_file_t& pe );
	[[nodiscard]] vmp_result_t detect_by_section_characteristics ( const pe_file_t& pe );
	[[nodiscard]] vmp_result_t detect_by_entry_point             ( const pe_file_t& pe );
	[[nodiscard]] vmp_result_t detect_by_deep_scan               ( const pe_file_t& pe );
	[[nodiscard]] bool         detect_vmp2_heuristic             ( const pe_file_t& pe );

	// Recognises 3.10+ output. That version randomises every section name on
	// each build, so ".vmp0", the name-collision trick and the entry point
	// signatures all miss. The stub's shape still gives it away: it owns the
	// entry point, it is executable, and the originals it swallowed are left
	// in front of it as virtual-only sections.
	[[nodiscard]] vmp_result_t detect_vmp310                     ( const pe_file_t& pe );

	// Promotes an ambiguous detection ("", "2.X", "2.XX-3.XX", "1.X-3.XX",
	// "old", "new") to "3.9+" or "3.10+" once the v3.9+ encrypted layout is
	// confirmed.
	[[nodiscard]] vmp_result_t refine_version_by_packer_layout   ( const pe_file_t& pe, vmp_result_t result, const packer_locate_t& loc );

	[[nodiscard]] vmp_result_t detect_vmprotect( const pe_file_t& pe );
	[[nodiscard]] vmp_result_t detect_vmprotect( bytes data );

}
