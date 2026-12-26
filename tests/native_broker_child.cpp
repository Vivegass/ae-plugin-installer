// Separate synthetic caller; never built into the installed launcher or worker.
#define PI_NATIVE_EMBED_FOR_TEST
#include "../native/broker_bootstrap.cpp"
#define PI_W1E_FIXTURE
#include "../native/broker_child.cpp"
#include <filesystem>
#include <fstream>
#include <iostream>

namespace fs=std::filesystem;
using namespace pi;
namespace w=pi::w1e;
static const char* phase="initial";
static void check(bool v){if(!v)throw 100;}
struct LocalFixtureAcl{void operator()(HANDLE)const{}}; // this test EXE only
static fs::path here(){wchar_t x[32768]{};auto n=GetModuleFileNameW(nullptr,x,32768);check(n&&n<32768);return fs::path(x).parent_path();}
int wmain(int argc,wchar_t**){
    if(argc!=1)return 64;
    try{
        check(system32_imports_flag()&&SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
        check(w::identity(GetCurrentProcess()).interactive);
        const auto dir=here(),bundle=dir/L"fixture-worker";
        const Entry pin[]={
#include <pi_native_worker_fixture_pin.inc>
        };
#if !defined(PI_NATIVE_WORKER_FIXTURE_PIN) || defined(PI_NATIVE_WORKER_RELEASE_PIN)
#error fixture pin only
#endif
        auto acquire=[&](){return check_tree(open_fixture_root(bundle.c_str()),pin,1,LocalFixtureAcl{});};
        unsigned char rnd[8]{};check(BCryptGenRandom(nullptr,rnd,8,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0);
        std::wstring suffix;for(auto v:rnd){suffix+=L"0123456789abcdef"[v>>4];suffix+=L"0123456789abcdef"[v&15];}
        auto unique=[&](auto prefix){return dir/(std::wstring(prefix)+suffix);};
        auto file=unique(L"w1e-subject-");
        auto create=[&](const fs::path&p,const char* data){Handle h(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,nullptr));check(h.valid());DWORD n=0,sz=DWORD(strlen(data));check(WriteFile(h.h,data,sz,&n,nullptr)&&n==sz);};
        create(file,"synthetic-subject");
        // No write rights are handed to the native worker.
        {
            Handle target(CreateFileW(file.c_str(),FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT,nullptr));check(target.valid());
            auto stamp=w::physical(target.h);
            w::Subject plan{};plan.intent=w::inspect_quarantine;plan.plan[0]=1;plan.generation[0]=2;plan.subject[0]=3;plan.expected=stamp;
            check(SetEnvironmentVariableW(L"PI_W1E_POISON",L"must-not-inherit"));
            phase="quarantine";auto image_lease=acquire();auto image_stamp=w::physical(w::single_image(image_lease));
            w::FixtureLaunchCheck ok{image_stamp};auto one=w::inspect_under_lease(acquire(),plan,target.h,&ok);
            check(ok.verified==1&&ok.resumed==1);
            phase="pre-resume mismatch";w::FixtureLaunchCheck no{image_stamp};no.additional_expected.file[0]^=1;
            bool veto=false;try{(void)w::inspect_under_lease(acquire(),plan,target.h,&no);}catch(const w::Refused&){veto=true;}
            check(veto&&no.verified==1&&no.resumed==0);
            check(one.status==w::matched&&one.intent==plan.intent&&one.observed.size==17);
            plan.intent=w::inspect_restore;
            phase="restore";auto two=w::inspect_under_lease(acquire(),plan,target.h);
            check(two.status==w::matched&&memcmp(&one.nonce,&two.nonce,sizeof(one.nonce))!=0);
            // Exercise each component independently. A stale receipt must not
            // expose any part of the actual subject stamp to its caller.
            auto expect_stale=[&](w::Stamp expected){
                plan.expected=expected;
                auto r=w::inspect_under_lease(acquire(),plan,target.h);
                check(r.status==w::stale&&w::exact(r.observed,w::Stamp{}));
                plan.expected=stamp;
            };
            phase="stale-size";auto wrong=stamp;wrong.size++;expect_stale(wrong);
            phase="stale-time";wrong=stamp;wrong.last_write^=1;expect_stale(wrong);
            phase="stale-file";wrong=stamp;wrong.file[0]^=1;if(!w::nonzero(wrong.file))wrong.file[1]=1;expect_stale(wrong);
            phase="stale-volume";wrong=stamp;wrong.volume=stamp.volume==1?2:1;expect_stale(wrong);
            auto refuses=[&](w::Subject invalid,HANDLE h){
                bool no=false;try{(void)w::inspect_under_lease(acquire(),invalid,h);}
                catch(const w::Refused&){no=true;}check(no);
            };
            phase="invalid-plan";auto invalid=plan;invalid.intent=99;refuses(invalid,target.h);
            invalid=plan;invalid.reserved=1;refuses(invalid,target.h);
            invalid=plan;invalid.generation={};refuses(invalid,target.h);
            phase="null-handle";refuses(plan,nullptr);
            bool rejected=false;
            check(SetEnvironmentVariableW(L"PI_W1E_POISON",nullptr));
            // Exact digest on arbitrary inert bytes is not a native-worker proof.
            // No executable payload or child creation in this negative case.
            phase="inert-image";auto bad=unique(L"w1e-inert-");check(fs::create_directory(bad));create(bad/L"pi-broker.exe","abc");
            const Entry inert[]={{L"pi-broker.exe","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}};
            plan.intent=w::inspect_quarantine;rejected=false;
            try{auto lease=check_tree(open_fixture_root(bad.c_str()),inert,1,LocalFixtureAcl{});
                (void)w::inspect_under_lease(std::move(lease),plan,target.h);}catch(const w::Refused&){rejected=true;}
            check(rejected);check(fs::remove(bad/L"pi-broker.exe"));check(fs::remove(bad));
        }
        phase="unchanged";{std::ifstream f(file,std::ios::binary);std::string value((std::istreambuf_iterator<char>(f)),{});
         check(value=="synthetic-subject");}
        check(fs::remove(file));
        std::cout<<"PASS native candidate inspection: suspended image checked; mismatch veto before resume; 2 intents; 4 stale fields redacted; invalid intent, reserved, generation and handle refused; inert image refused; clean env; unique nonce; unchanged fixture\n";
        return 0;
    }catch(...){std::cerr<<"native child fixture failed: "<<phase<<"\n";return 1;}
}

