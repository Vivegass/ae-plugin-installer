// One independently approved physical file per private build. No path, ACL,
// command, registry data or confirmation accepted from the portable client.
#define PI_SINGLE_ARTIFACT
#if defined(PI_NATIVE_EMBED_FOR_TEST) || defined(PI_W1G_FIXTURE) || defined(PI_W1H_FIXTURE) || defined(PI_W1J_ARTIFACT_BUILD)
#error Incompatible admission profiles
#endif
#ifdef PI_CATALOG
#if defined(PI_PROTECTED_QA) || defined(PI_PRIVATE_SETUP)
#error Conflicting catalog profile
#endif
#include "catalog_profile.hpp"
#ifdef PI_PRIVATE_TEST
#include <catalog_test_root.hpp>
#endif
#elif defined(PI_PROTECTED_QA)
#ifdef PI_PRIVATE_TEST
#error Select one test profile
#endif
#include "protected_qa_profile.hpp"
#else
#include <pi_single_profile.hpp>
#endif
#include "registered_transfer.cpp"
#if defined(PI_PRIVATE_SETUP) && (defined(PI_PRIVATE_TEST) || defined(PI_PROTECTED_QA))
#error Private deployment cannot contain test code
#endif
#include <tlhelp32.h>
#include <iostream>
namespace single {
using namespace pi;
namespace g = pi::w1g;
namespace h = pi::w1h;
namespace p = pi_single;
struct Cancelled {};
struct Busy {};
static bool uncertain = false;

static void check_acl(HANDLE f) {
#ifndef PI_PRIVATE_TEST
    ProtectedACL{}(f);
#else
    (void)f; // Only the pinned inert object in the disposable non-elevated build.
#endif
}

static void idle() {
#if !defined(PI_PRIVATE_TEST) && !defined(PI_PROTECTED_QA)
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    PROCESSENTRY32W e{sizeof(e)};
    require(snap.valid() && Process32FirstW(snap.h,&e));
    do {
        for (auto app : {L"AfterFX.exe",L"aerender.exe",L"aerendercore.exe",
                         L"Adobe Premiere Pro.exe",L"Adobe Media Encoder.exe",
                         L"dynamiclinkmanager.exe",L"dynamiclinkmediaserver.exe"
#ifdef PI_PANEL
                         ,L"CEPHtmlEngine.exe"
#endif
                         })
            if (!_wcsicmp(e.szExeFile,app)) throw Busy{};
    } while (Process32NextW(snap.h,&e));
    require(GetLastError()==ERROR_NO_MORE_FILES);
#endif
}

static Handle directory(HANDLE parent,const wchar_t* name,bool writable) {
    std::wstring part(name);
    require(!part.empty() && part.size()<128 && part!=L"." && part!=L".." &&
            part.find_first_of(L"/\\:")==part.npos);
    UNICODE_STRING us{};
    us.Length=us.MaximumLength=USHORT(part.size()*2); us.Buffer=part.data();
    OBJECT_ATTRIBUTES oa{}; InitializeObjectAttributes(&oa,&us,0,parent,nullptr);
    IO_STATUS_BLOCK io{};
    HANDLE raw{};
    auto nt=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));
    require(nt && nt(&raw,READ_CONTROL|SYNCHRONIZE|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|
#ifdef PI_PANEL
                (writable?FILE_ADD_SUBDIRECTORY:0),
#else
                (writable?FILE_ADD_FILE:0),
#endif
                &oa,&io,nullptr,0,FILE_SHARE_READ|FILE_SHARE_WRITE,
                FILE_OPEN,FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|FILE_DIRECTORY_FILE,
                nullptr,0)==0 && raw);
    Handle result(raw);
    check_acl(raw);
    require(g::identity(raw,true).volume==p::volume);
    return result;
}

static Lease anchor() {
#ifdef PI_PRIVATE_TEST
    Handle root(CreateFileW(p::test_root,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    require(root.valid() && g::dos(root.h)==p::test_root && g::identity(root.h,true).volume==p::volume);
    Lease result; result.handles.push_back(std::move(root)); return result;
#else
    return g::known_program_files();
#endif
}

static Lease target(bool add) {
    auto held=anchor();
#if defined(PI_CATALOG) && !defined(PI_PRIVATE_TEST)
    if(p::x86) {
        require(held.handles.size()==2 && g::dos(held.handles.back().h)==LR"(C:\Program Files)");
        held.handles.pop_back();
        held.handles.push_back(directory(held.handles.front().h,L"Program Files (x86)",false));
    }
#elif defined(PI_PANEL_X86)
    require(held.handles.size()==2 && g::dos(held.handles.back().h)==LR"(C:\Program Files)");
    held.handles.pop_back();
    held.handles.push_back(directory(held.handles.front().h,L"Program Files (x86)",false));
#endif
    for (size_t i=0;i<std::size(p::parts);++i) {
        held.handles.push_back(directory(held.handles.back().h,p::parts[i],add && i+1==std::size(p::parts)));
#ifdef PI_CATALOG
        require(g::dos(held.handles.back().h)==g::dos(held.handles[held.handles.size()-2].h)+L"\\"+p::parts[i]);
#endif
    }
    auto key=g::identity(held.handles.back().h,true);
    require(key.volume==p::volume && key.file==p::parent_id);
    return held;
}

static void verify(const h::Stamp& s) {
    require(s.file.volume==p::volume && s.file.file==p::file_id && s.size==p::bytes &&
            std::string(s.digest.data(),64)==p::sha && s.parent.file==p::parent_id &&
            s.parent.volume==p::volume);
}

static Lease installation() {
    auto app=anchor();
    app.handles.push_back(directory(app.handles.back().h,p::folder,false));
    auto dir=app.handles.back().h;
    auto image=relative(dir,L"PiAex.exe",false);
    check_acl(image.h);
    wchar_t current[32768]{};
    auto n=GetModuleFileNameW(nullptr,current,32768);
    require(n && n<32768 && g::dos(image.h)==current && g::identity(image.h,false).volume==p::volume);
    app.handles.insert(app.handles.begin(),std::move(image));
    return app;
}

static h::Vault vault(Lease app) {
    auto base=app.handles.back().h;
    // Administrator-installed sealed layout. Existing ledger rows bind all four
    // object IDs; a missing journal is never recreated by this executable.
    auto q=h::opened(base,h::Node::qdir,{},h::Open::metadata);
    auto b=h::opened(base,h::Node::bdir,{},h::Open::metadata);
    auto j=h::opened(base,h::Node::journal,{},h::Open::metadata);
    h::Enroll issued{1,g::identity(base,true),g::identity(q.h,true),
                     g::identity(b.h,true),g::identity(j.h,false)};
#if defined(PI_CATALOG) || (!defined(PI_PRIVATE_TEST) && !defined(PI_PROTECTED_QA))
    auto seal=relative(base,L"scope.bin",false);
    check_acl(seal.h);
    h::Enroll expected{};
    DWORD got{};
    require(h::length(seal.h)==sizeof(expected) &&
            ReadFile(seal.h,&expected,sizeof(expected),&got,nullptr) &&
            got==sizeof(expected) && h::eq(issued,expected));
#endif
    return h::Vault(std::move(app),issued,check_acl);
}

static h::Reply confirm(const h::Prompt& info) {
    verify(info.plan.original);
    idle();
    bool put=info.plan.direction==h::Dir::put;
#if !defined(PI_PRIVATE_TEST) && !defined(PI_PROTECTED_QA)
    std::wstring sha(p::sha,p::sha+64);
#ifdef PI_PANEL
    std::wstring text=put?L"Переместить всю системную папку CEP в карантин?":L"Вернуть всю папку CEP без перезаписи?";
    text+=L"\nДля всех пользователей, включая настройки и личные файлы.\n\n"+info.path+
          L"\nSHA-256 состава: "+sha+L"\nКод: "+h::hexid(info.plan.nonce);
    if (MessageBoxW(nullptr,text.c_str(),L"Pi · системная панель CEP",
#else
    std::wstring text=put?L"Переместить один файл в карантин?":L"Вернуть исходный файл без перезаписи?";
    text+=L"\n\n"+info.path+L"\nID: "+h::hexid(info.plan.original.file.file)+
          L"\nSHA-256: "+sha+L"\n\nВсе эффекты этого файла могут стать недоступны. "
          L"Состав пакета и зависимости не подтверждены. Запись об установке останется.\n\nКод: "+
          h::hexid(info.plan.nonce);
    if (MessageBoxW(nullptr,text.c_str(),L"Pi · один файл AEX",
#endif
                    MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING|MB_SETFOREGROUND)!=IDYES) throw Cancelled{};
#elif defined(PI_PROTECTED_QA)
    // The test package can only interact with its own sealed ASCII marker.
    require(info.path==std::wstring(p::expected_path));
    (void)put;
#else
    (void)put;
#endif
    idle();
    return {true,info.plan.nonce,info.key};
}

static h::Dig basis() { return h::hash(p::sha,64); }

#ifdef PI_CATALOG
#include "catalog.hpp"
#endif

static void put(h::Vault& v, h::Ledger& ledger, HANDLE parent) {
    require(!ledger.has && h::can_start_put(ledger.rows));
    auto src=g::exact_leaf(parent,true);
    check_acl(src.h);
    auto original=h::stamp(g::read(parent,src.h));
    verify(original);
    auto id=h::fresh();
    h::Plan plan{h::policy_slot,h::Dir::put,id,id,v.issued,original,basis(),0};
    h::distinct(plan,parent,v.issued);
    auto start=GetTickCount64();
#ifdef PI_CATALOG
    require(preapproved && h::eq(approved_stamp,original) && GetTickCount64()-approved_at<120000);
#else
    h::authorize(plan,parent,confirm);
#endif
    require(h::eq(h::stamp(g::read(parent,src.h)),original));
    uncertain=true;
    h::append(v,plan,h::qIntent,{});
    auto copy=h::materialize_backup(v,plan,src.h);
    auto backup=h::opened(v.b.h,h::Node::copy,id,h::Open::read_only);
    check_acl(backup.h);
    require(h::eq(h::stamp(g::read(v.b.h,backup.h)),copy));
    h::append(v,plan,h::qPrepared,copy);
    check_acl(parent); check_acl(src.h);
    require(h::eq(h::stamp(g::read(parent,src.h)),original) && GetTickCount64()-start<120000);
    idle();
    h::no_replace(src.h,v.q.h,h::Node::qfile,id);
    auto back=h::opened(v.q.h,h::Node::qfile,id,h::Open::read_only);
    check_acl(back.h);
    require(h::absent(parent,h::Node::leaf,{}) &&
            h::physical_equal(h::stamp(g::read(v.q.h,back.h)),original) &&
            h::physical_equal(h::stamp(g::read(v.q.h,src.h)),original) &&
            h::eq(h::stamp(g::read(v.b.h,backup.h)),copy));
    h::append(v,plan,h::qDone,copy);
}

#ifdef PI_PROTECTED_QA
#include "protected_qa.hpp"
#endif
#ifdef PI_PRIVATE_SETUP
#include "private_setup.hpp"
#endif
static int run(std::wstring op) {
    require(system32_imports_flag() && SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
    HANDLE token{}; require(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));
    Handle held(token);
    DWORD got{}; TOKEN_ELEVATION_TYPE elevation{};
    require(GetTokenInformation(token,TokenElevationType,&elevation,sizeof(elevation),&got));
#ifdef PI_CATALOG
    auto encoded=op.find(L':');
    require(encoded!=op.npos);
    auto tail=op.substr(encoded+1,64);
    require(tail.size()==64 && op.size()>encoded+66 && op[encoded+65]==L':');
    parse_descriptor(op.substr(encoded+66));
    op.resize(encoded);
    require(op==L"put" || op==L"restore" || op==L"inspect");
#endif
#ifdef PI_PRIVATE_TEST
    require(elevation==TokenElevationTypeLimited);
#else
    if (op!=L"inspect") require(elevation==TokenElevationTypeFull);
#endif
#ifdef PI_PROTECTED_QA
    require(elevation==TokenElevationTypeFull);
    if(op==L"enroll-test") return enroll_test();
    read_test_pins();
#endif
    auto parent=target(op==L"restore" || op.rfind(L"restore:",0)==0);
    auto dir=parent.handles.back().h;
    if (op==L"inspect") {
        auto file=g::exact_leaf(dir,false);
        check_acl(file.h);
#ifdef PI_CATALOG
        require(g::dos(file.h)==g::dos(dir)+L"\\"+p::basename);
#endif
        verify(h::stamp(g::read(dir,file.h)));
        idle();
        return 0;
    }
#if defined(PI_PRIVATE_SETUP)
    require(op==L"install");
    return install_profile(dir);
#else
#if !defined(PI_PRIVATE_TEST) && !defined(PI_PROTECTED_QA) && !defined(PI_CATALOG)
    auto sep=op.find(L':');
    require(sep!=op.npos && op.size()==sep+65);
    auto tail=op.substr(sep+1);
    op.resize(sep);
    require(op==L"put" || op==L"restore");
#endif
    require(op==L"put" || op==L"restore" || op==L"status");
#ifdef PI_CATALOG
    if(op==L"put")approve_put(dir);
    auto v=vault(catalog_slot(op==L"put" && tail==std::wstring(64,L'0')));
#else
    auto v=vault(installation());
#endif
    auto ledger=h::load(v);
    if (ledger.busy) return 71;
#if defined(PI_CATALOG) || (!defined(PI_PRIVATE_TEST) && !defined(PI_PROTECTED_QA))
    std::wstring actual;
    for (auto byte:ledger.tail) {
        actual.push_back(L"0123456789abcdef"[byte>>4]);
        actual.push_back(L"0123456789abcdef"[byte&15]);
    }
    require(actual==tail);
#endif
    if (op==L"put") {
        put(v,ledger,dir);
        return 0;
    }
    if (!ledger.has) {
        require(op==L"status");
        auto file=g::exact_leaf(dir,false);
        check_acl(file.h);
        verify(h::stamp(g::read(dir,file.h)));
        return 10;
    }
    const auto& active=ledger.active;
    verify(active.plan.original);
    require(active.plan.owner==basis());
    auto id=active.plan.quarantine;
    if (op==L"status") {
        auto file=h::opened(v.q.h,h::Node::qfile,id,h::Open::read_only);
        auto backup=h::opened(v.b.h,h::Node::copy,id,h::Open::read_only);
        check_acl(file.h); check_acl(backup.h);
        require(h::absent(dir,h::Node::leaf,{}) &&
                h::physical_equal(h::stamp(g::read(v.q.h,file.h)),active.plan.original) &&
                h::eq(h::stamp(g::read(v.b.h,backup.h)),active.backup));
        return 11;
    }
    h::restore(v,id,[&](const h::Record& r){
        require(h::eq(r,active));
        return std::move(parent);
    },[](const h::Prompt& info){
        auto reply=confirm(info);
        uncertain=true;
        return reply;
    });
    return 0;
#endif
}
}
int wmain(int argc,wchar_t**argv) {
    if(argc!=2) return 64;
    try {return single::run(argv[1]);}
    catch(const single::Cancelled&) {return 2;}
    catch(const single::Busy&) {return single::uncertain?71:32;}
    catch(const pi::w1h::Collision&) {return single::uncertain?71:17;}
    catch(...) {
#ifdef PI_PROTECTED_QA
        if(single::qa_phase) return single::qa_phase;
#endif
        return single::uncertain?71:78;
    }
}
