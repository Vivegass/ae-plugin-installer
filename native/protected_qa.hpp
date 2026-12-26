// Included only inside namespace single for the protected inert QA build.
// No paths or plugin names from the caller. No overwrite, shell or cleanup.
static int qa_phase=0;
struct Pins { g::Key app, parent, marker, neighbor, image; };

#include "protected_create.hpp"

static void read_test_pins() {
    auto pf=anchor();
    auto root=pf.handles.back().h;
    require(g::dos(root)==LR"(C:\Program Files)");
    p::volume=g::identity(root,true).volume;
    auto app=directory(root,p::folder,false);
    auto pins=relative(app.h,L"test.bin",false);
    check_acl(pins.h);
    Pins data{};
    DWORD n{};
    require(h::length(pins.h)==sizeof(data) &&
            ReadFile(pins.h,&data,sizeof(data),&n,nullptr) && n==sizeof(data) &&
            g::same(data.app,g::identity(app.h,true)));
    auto image=relative(app.h,L"PiAex.exe",false);
    check_acl(image.h);
    require(g::same(data.image,g::identity(image.h,false)));
    auto plug=directory(app.h,L"Plug-ins",false);
    auto other=relative(plug.h,L"Neighbor.aex",false);
    check_acl(other.h);
    auto state=g::read(plug.h,other.h);
    require(g::same(state.file,data.neighbor) && g::same(state.parent,data.parent) &&
            state.sha==p::sha && !g::same(data.marker,data.neighbor));
    p::parent_id=data.parent.file;
    p::file_id=data.marker.file;
}

static int child(const std::wstring& image,const std::wstring& cwd,const wchar_t* verb) {
    auto cmd=L"\""+image+L"\" "+verb;
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION process{};
    require(CreateProcessW(image.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,
                           nullptr,cwd.c_str(),&si,&process));
    Handle thread(process.hThread),proc(process.hProcess);
    DWORD code{};
    require(WaitForSingleObject(proc.h,30000)==WAIT_OBJECT_0 && GetExitCodeProcess(proc.h,&code));
    return int(code);
}

static int enroll_test() {
#ifndef PI_QA_INSTALLER
    return 64;
#else
    qa_phase=101;
    auto pf=anchor();
    auto root=pf.handles.back().h;
    require(g::dos(root)==LR"(C:\Program Files)");
    p::volume=g::identity(root,true).volume;
    auto resource=FindResourceW(nullptr,MAKEINTRESOURCEW(101),RT_RCDATA);
    require(resource);
    auto size=SizeofResource(nullptr,resource);
    require(size>0 && size<=4*1024*1024);
    auto loaded=LoadResource(nullptr,resource);
    require(loaded);
    auto bytes=LockResource(loaded);
    require(bytes);
    qa_phase=102;
    {
        auto app=create_new(root,p::folder,true);
        qa_phase=103;
        auto plugins=create_new(app.h,L"Plug-ins",true);
        auto backup=create_new(app.h,L"backup",true);
        auto quarantine=create_new(app.h,L"quarantine",true);
        write_new(app.h,L"operations.bin",p::payload,0);
        Pins pins{g::identity(app.h,true),g::identity(plugins.h,true),
                  write_new(plugins.h,p::basename,p::payload,DWORD(p::bytes)),
                  write_new(plugins.h,L"Neighbor.aex",p::payload,DWORD(p::bytes)),
                  write_new(app.h,L"PiAex.exe",bytes,size)};
        write_new(app.h,L"test.bin",&pins,sizeof(pins));
    }
    qa_phase=104;
    read_test_pins();
    auto app=directory(root,p::folder,false);
    auto image=relative(app.h,L"PiAex.exe",false);
    check_acl(image.h);
    DWORD got{};
    std::vector<BYTE> copy(size);
    require(h::length(image.h)==size && ReadFile(image.h,copy.data(),size,&got,nullptr) &&
            got==size && !memcmp(copy.data(),bytes,size));
    auto run=[&](const wchar_t* verb,int expected,int phase) {
        qa_phase=phase;
        int actual=child(g::dos(image.h),g::dos(app.h),verb);
        require(actual==expected);
    };
    run(L"status",10,105);
    run(L"put",0,106);
    run(L"status",11,107);
    run(L"put",78,108);
    run(L"restore",0,109);
    run(L"status",10,110);
    run(L"restore",78,111);
    qa_phase=112;
    read_test_pins();
    auto journal=relative(app.h,L"operations.bin",false);
    require(h::length(journal.h)==5*sizeof(h::Record));
    write_new(app.h,L"roundtrip.ok",p::sha,64);
    return 0;
#endif
}
