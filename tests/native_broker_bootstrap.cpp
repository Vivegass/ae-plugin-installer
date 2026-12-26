// W1d native test (no elevation, no Program Files, no child or real broker).
// Compile separately: see native/broker_bootstrap.cpp. Keep both TUs separate.
#define PI_NATIVE_EMBED_FOR_TEST
#include "../native/broker_bootstrap.cpp"
#include <filesystem>
#include <fstream>
#include <iostream>

namespace fs = std::filesystem;
using namespace pi;
static void check(bool b) { if (!b) throw 100; }
template<class Fn> static void refused(Fn fn) { bool fail=false; try{fn();}catch(const Denied&){fail=true;}check(fail); }
static void put(const fs::path& p,const char *s) { std::ofstream f(p,std::ios::binary); f<<s;check(f.good()); }
static std::wstring self_dir() { wchar_t p[32768]{};auto n=GetModuleFileNameW(nullptr,p,32768);check(n&&n<32768);return fs::path(p).parent_path().native(); }
static void synthetic_acl(const wchar_t* s,bool ancestor=false) {
    PSECURITY_DESCRIPTOR sd=nullptr;check(ConvertStringSecurityDescriptorToSecurityDescriptorW(s,1,&sd,nullptr)!=FALSE);
    struct FreeIt{PSECURITY_DESCRIPTOR sd;~FreeIt(){LocalFree(sd);}} freed{sd};
    PSID owner=nullptr;PACL acl=nullptr;BOOL def=FALSE,present=FALSE;
    check(GetSecurityDescriptorOwner(sd,&owner,&def)&&GetSecurityDescriptorDacl(sd,&present,&acl,&def)&&present);
    ProtectedACL::validate(owner,acl,ancestor);
}
struct FixtureACL { void operator()(HANDLE) const {} }; // only in this separately linked fixture
int wmain(int argc,wchar_t**) {
    if(argc!=1) return 64;
    try {
        check(system32_imports_flag());
        check(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=FALSE);
        HANDLE raw{};check(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw)!=FALSE);Handle tok(raw);
        TOKEN_ELEVATION el{};DWORD len=0;check(GetTokenInformation(tok.h,TokenElevation,&el,sizeof(el),&len)&&!el.TokenIsElevated);
        synthetic_acl(L"O:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)");
        refused([]{synthetic_acl(L"O:BUD:P(A;;FR;;;BU)");});
        refused([]{synthetic_acl(L"O:SYD:P(A;;FW;;;BU)");});
        refused([]{synthetic_acl(L"O:SYD:P(A;;WD;;;WD)");});
        synthetic_acl(L"O:SYD:P(A;;0x4;;;BU)",true);
        refused([]{synthetic_acl(L"O:SYD:P(A;;0x4;;;BU)");});
        refused([]{synthetic_acl(L"O:SYD:P(A;;0x40;;;BU)",true);});
#ifdef PI_NATIVE_TEST_PACK
        static const Entry frozen[]={
#include <pi_fixture_pin.inc>
        };
#if !defined(PI_BROKER_PIN_ROLE_FIXTURE) || PI_BROKER_PIN_ROLE_FIXTURE != 1 || defined(PI_BROKER_PIN_ROLE_RELEASE)
#error The fixture may only use a test-purpose pin.
#endif
        {
            fs::path distribution=fs::path(self_dir())/L"qa-pack";
            auto held=check_tree(open_fixture_root(distribution.c_str()),frozen,sizeof(frozen)/sizeof(frozen[0]),FixtureACL{});
            check(held.handles.size()>=sizeof(frozen)/sizeof(frozen[0]));
            std::cout<<"PASS: native held-byte verification of "<<sizeof(frozen)/sizeof(frozen[0])<<" files of the real synthetic build (NOT a protected deployment)\n";
        }
#endif
        unsigned char r[8];check(BCryptGenRandom(nullptr,r,8,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0);
        std::wstring rnd;for(auto x:r) {rnd+=L"0123456789abcdef"[x>>4];rnd+=L"0123456789abcdef"[x&15];}
        fs::path root=fs::path(self_dir())/(L"pi-w1d-fixture-"+rnd);
        check(fs::create_directory(root));check(fs::create_directory(root/L"runtime"));
        auto exe=root/L"pi-broker.exe", dll=root/L"runtime"/L"engine.dll";
        put(exe,"abc");put(dll,"abc");
        const Entry items[]={{L"pi-broker.exe","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
                             {L"runtime/engine.dll","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}};
        auto fixture=[&]{return check_tree(open_fixture_root(root.c_str()),items,2,FixtureACL{});};
        {
            auto guard=fixture();check(guard.handles.size()==4);
            SetLastError(0);
            Handle concurrent(CreateFileW(exe.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                                         nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
            check(!concurrent.valid()&&GetLastError()==ERROR_SHARING_VIOLATION);
        }
        put(dll,"abc"); // releasing the lease releases the share constraint
        refused([&]{check_tree(open_fixture_root(root.c_str()),items,2,ProtectedACL{});});
        put(dll,"abd");refused(fixture);put(dll,"abc");
        put(root/L"extra.dll","abc");refused(fixture);check(fs::remove(root/L"extra.dll"));
        check(fs::create_directory(root/L"extra"));refused(fixture);check(fs::remove(root/L"extra"));
        fs::path alias=fs::path(self_dir())/(L"pi-w1d-alias-"+rnd+L".dll");
        check(CreateHardLinkW(alias.c_str(),dll.c_str(),nullptr)!=FALSE);
        refused(fixture);check(fs::remove(alias));
        fs::path ads(dll.native()+L":fixture");put(ads,"payload");refused(fixture);check(DeleteFileW(ads.c_str())!=FALSE);
        check(fs::remove(dll));refused(fixture);
        Entry escape[]={items[0],{L"../engine.dll",items[1].sha}};
        refused([&]{check_tree(open_fixture_root(root.c_str()),escape,2,FixtureACL{});});
        Entry duplicate[]={items[0],{L"PI-BROKER.EXE",items[0].sha}};
        refused([&]{check_tree(open_fixture_root(root.c_str()),duplicate,2,FixtureACL{});});
        check(fs::remove(exe));check(fs::remove(root/L"runtime"));check(fs::remove(root));
        std::cout<<"PASS: native held bundle, immutable lease, ACL refusal, digest, extras, missing, hardlink, ADS, pin shape\n";
        return 0;
    } catch(...) { std::cerr<<"native fixture failed\n";return 1; }
}

