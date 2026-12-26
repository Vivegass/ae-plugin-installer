// Private per-file installer. The worker is an embedded resource, never an
// adjacent file. This binary cannot move a plugin or repair an existing vault.
#include "protected_create.hpp"
static int install_profile(HANDLE dir) {
    auto pf=anchor();
    auto root=pf.handles.back().h;
    require(g::dos(root)==LR"(C:\Program Files)" && !wcscmp(p::folder,L"PiAexPrivate"));
    auto original=g::exact_leaf(dir,false);
    check_acl(original.h);
    auto stamp=h::stamp(g::read(dir,original.h));
    verify(stamp);
    auto resource=FindResourceW(nullptr,MAKEINTRESOURCEW(101),RT_RCDATA);
    require(resource);
    auto size=SizeofResource(nullptr,resource);
    require(size>0 && size<=4*1024*1024);
    auto loaded=LoadResource(nullptr,resource);
    require(loaded);
    auto bytes=LockResource(loaded);
    require(bytes);
    auto text=std::wstring(L"Установить исполнитель Pi для указанного объекта?\n\n")+
        g::dos(dir)+L"\\"+p::basename+L"\nSHA-256: "+std::wstring(p::sha,p::sha+64)+
        L"\n\nКаталог: C:\\Program Files\\PiAexPrivate\n"
        L"Объект останется на месте. Перенос в карантин потребует отдельного подтверждения.";
    if (MessageBoxW(nullptr,text.c_str(),L"Pi · установка исполнителя",
                    MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES) throw Cancelled{};
    require(h::eq(h::stamp(g::read(dir,original.h)),stamp));
    auto app=create_new(root,p::folder,true);
    auto q=create_new(app.h,L"quarantine",true);
    auto b=create_new(app.h,L"backup",true);
    auto journal=write_new(app.h,L"operations.bin",bytes,0);
    h::Enroll issued{1,g::identity(app.h,true),g::identity(q.h,true),g::identity(b.h,true),journal};
    write_new(app.h,L"PiAex.exe",bytes,size);
    auto image=relative(app.h,L"PiAex.exe",false);
    check_acl(image.h);
    std::vector<BYTE> copy(size);
    DWORD got{};
    require(h::length(image.h)==size && ReadFile(image.h,copy.data(),size,&got,nullptr) &&
            got==size && !memcmp(copy.data(),bytes,size));
    write_new(app.h,L"scope.bin",&issued,sizeof(issued));
    return 0;
}
