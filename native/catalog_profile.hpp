#pragma once
#include <array>
#include <string>
#include <vector>
namespace pi_single {
constexpr wchar_t folder[]=L"PiQuarantineV1";
wchar_t basename[97]{};
std::vector<std::wstring> components;
std::vector<const wchar_t*> parts;
unsigned long long volume{},bytes{};
std::array<unsigned char,16> file_id{},parent_id{};
char sha[65]{};
bool x86=false;
std::vector<unsigned char> descriptor;
std::wstring slot;
}
