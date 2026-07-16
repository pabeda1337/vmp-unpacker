#pragma once

#include <string>

#include "types.h"
#include "pe.h"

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

	[[nodiscard]] vmp_result_t detect_vmprotect( bytes data );

}
