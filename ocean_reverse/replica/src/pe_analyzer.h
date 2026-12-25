#pragma once
#include "scanner.h"

#include <cstdint>
#include <string>
#include <vector>

// Clean-room static PE analyzer (no external libraries, no code execution, no network).
// Exported helpers can be used directly to generate a PE report for a single file.

struct PeDataDirectory {
    uint32_t rva = 0;
    uint32_t size = 0;
};

struct PeSectionInfo {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawPointer = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
    bool executable = false;
    bool writable = false;
    bool readable = false;
    bool rwx = false;
};

struct PeImportInfo {
    std::string dll;
    std::string function;
    bool ordinal = false;
};

struct PeReport {
    bool isPe = false;               // MZ + PE signature + basic headers parsed
    bool parsed = false;             // full parse completed (report fields are valid)
    bool is64 = false;               // PE32+ optional header
    bool isDll = false;              // IMAGE_FILE_DLL
    std::string error;               // parse/read error when parsed == false
    std::wstring path;

    // COFF / optional header
    uint16_t machine = 0;
    uint32_t timeDateStamp = 0;
    uint16_t characteristics = 0;
    uint16_t optionalMagic = 0;
    uint16_t subsystem = 0;
    uint32_t entryPointRva = 0;
    uint64_t imageBase = 0;
    uint32_t sectionAlignment = 0;
    uint32_t fileAlignment = 0;
    uint32_t sizeOfHeaders = 0;
    uint32_t sizeOfImage = 0;
    uint32_t declaredSections = 0;
    uint64_t fileSize = 0;
    bool truncatedSections = false;
    uint32_t numberOfRvaAndSizes = 0;
    PeDataDirectory directories[16]{};

    // DOS stub / Rich header
    bool hasRichHeader = false;
    uint32_t richHeaderOffset = 0;

    // Certificate table (data directory index 4)
    bool hasCertificateDir = false;
    bool certDirValid = false;
    bool certDirInvalid = false;
    uint32_t certOffset = 0;
    uint32_t certSize = 0;
    bool wvtChecked = false;
    std::wstring signatureStatus = L"Unsigned"; // Signed / Unsigned / Invalid / Unverified

    // Imports
    std::string imphash;
    std::vector<std::string> importedDlls;
    std::vector<PeImportInfo> imports;
    std::vector<std::string> suspiciousImports;  // "dll!Func"
    std::vector<std::string> injectionImports;   // subset: injection / evasion / remote / network / crypto
    uint32_t importDllCount = 0;
    uint32_t importFuncCount = 0;
    uint32_t suspiciousImportCount = 0;
    uint32_t injectionImportCount = 0;
    bool importParseIssue = false;

    // Sections / entropy
    std::vector<PeSectionInfo> sections;
    double maxSectionEntropy = 0.0;
    uint32_t highEntropySections = 0;

    // Overlay
    uint64_t overlayOffset = 0;
    uint64_t rawOverlaySize = 0;   // fileSize - max(section raw end, headers)
    uint64_t overlayDataSize = 0;  // rawOverlaySize minus a trailing certificate table
    bool overlayLarge = false;     // overlayDataSize > 4096
    bool certInOverlay = false;
    bool overlayHasMz = false;
    bool overlayHasPe = false;
    bool overlayHasEmbeddedPe = false; // validated MZ + e_lfanew + PE signature inside overlay
    uint64_t embeddedPeOffset = 0;     // absolute file offset of embedded MZ

    // Flags
    bool rwxSection = false;
    bool highEntropy = false;
    bool packedHints = false;
    bool entryPointOutsideSections = false;
    bool sectionDataOutOfBounds = false;
    bool sectionOverlapsHeaders = false;
    bool missingCertificate = false;
    bool invalidSignature = false;

    // Anomaly evaluation: anomalyScore is the weighted risk sum, highRiskCount is the
    // number of anomaly entries. A finding requires highRiskCount >= 2 (or an embedded
    // PE in the overlay); severity is High when anomalyScore >= 3 or embedded PE.
    int anomalyScore = 0;
    int highRiskCount = 0;
    std::vector<std::wstring> anomalies;
    bool suspicious = false;
    std::wstring severity = L"Info";
};

// Parses a PE image already held in memory. Does not call WinVerifyTrust; when a
// certificate table is present signatureStatus is reported as "Unverified".
bool AnalyzePeBytes(const std::vector<uint8_t>& data, const std::wstring& path, PeReport& out);

// Reads and parses a local PE file (max 64 MB, UNC/network paths skipped), runs
// WinVerifyTrust without network access, and evaluates anomalies.
bool AnalyzePeFile(const std::wstring& path, PeReport& out);

// Concise single-line summary (machine, compile time, subsystem, sections, entropy,
// overlay, signature, imphash, suspicious imports count).
std::wstring FormatPeSummary(const PeReport& report);

// Full single-line report including sections, imported DLLs, suspicious APIs and anomalies.
std::wstring FormatPeDetails(const PeReport& report);

// Bounded PE scan of selected game process images and suspicious-token executables
// in TEMP, Downloads, Minecraft, FiveM and RedM plugin directories.
ScanEvidence RunPeAnalysis(const std::vector<std::wstring>& selectedGames);
