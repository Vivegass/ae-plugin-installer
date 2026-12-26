#pragma once
#include <array>
namespace pi_single {
constexpr wchar_t folder[]=L"PiAexQA-20261225";
constexpr wchar_t basename[]=L"Pi Test.aex";
constexpr const wchar_t* parts[]={folder,L"Plug-ins"};
constexpr wchar_t expected_path[]=LR"(C:\Program Files\PiAexQA-20261225\Plug-ins\Pi Test.aex)";
constexpr char payload[]="Pi isolated QA AEX; never load into Adobe.\r\n";
constexpr char sha[]="9cfd8063be407c50727f09ed01735ef750f3ccd7afffbb2f1d1f7ea16cca838e";
constexpr unsigned long long bytes=sizeof(payload)-1;
unsigned long long volume=0;
std::array<unsigned char,16> file_id{},parent_id{};
}
