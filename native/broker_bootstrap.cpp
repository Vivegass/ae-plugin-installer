// Native pre-Python lease for an exact, independently pinned onedir release.
// Build x64: cl /std:c++17 /EHsc /MT /O2 /guard:cf /DUNICODE /D_UNICODE
//   /D_WIN32_WINNT=0x0A00 native\broker_bootstrap.cpp /link /MANIFEST:EMBED /DEPENDENTLOADFLAG:0x800
// A trusted distributor installs THIS launcher independently. For a pinned build,
// explicitly define PI_USE_TRUSTED_RELEASE_PIN and provide <pi_broker_release_pin.inc>
// as C++ Entry initializers with PI_BROKER_PIN_ROLE_RELEASE=1 from that distributor, NOT from the machine being checked.
// That tag prevents a fixture mix-up, not a forged build: a trusted installer must independently authenticate the launcher.
// The default build has no release pin. No argv/env/sidecar pin, UAC, child or writer.
// Pin/update the entire runtime as one release. Keep the Lease alive through any
// future trusted child handoff. Never turn its boolean/exit status into a grant.
#if !defined(_WIN64) || defined(_DLL)
#error Build the x64 bootstrap with the static MSVC runtime (/MT), not a mutable app-local CRT.
#endif
#if defined(PI_USE_TRUSTED_RELEASE_PIN) && (defined(PI_NATIVE_EMBED_FOR_TEST) || defined(PI_NATIVE_TEST_PACK))
#error A fixture build cannot use a release trust anchor.
#endif
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>
#pragma comment(lib,"Advapi32.lib")
#pragma comment(lib,"Shell32.lib")
#pragma comment(lib,"Ole32.lib")
#pragma comment(lib,"Bcrypt.lib")
#pragma comment(lib,"uuid.lib")

namespace pi {
struct Denied {};
inline void require(bool v){if(!v)throw Denied{};}
struct Handle {
    HANDLE h=nullptr;
    explicit Handle(HANDLE value=nullptr):h(value){}
    bool valid()const{return h&&h!=INVALID_HANDLE_VALUE;}
    ~Handle(){if(valid())CloseHandle(h);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    Handle(Handle&& o) noexcept:h(o.h){o.h=nullptr;}
    Handle& operator=(Handle&& o) noexcept {if(this!=&o){if(valid())CloseHandle(h);h=o.h;o.h=nullptr;}return *this;}
};
struct Entry {const wchar_t* relative; const char* sha;};
struct Lease {std::vector<Handle> handles;}; // owns every directory incl. protected ancestors, and every file
// This negative gate detects a wrongly linked build. The distributor must also
// verify this PE field (and imports) BEFORE delivery: startup imports load before wmain.
static bool system32_imports_flag(){
    auto base=reinterpret_cast<const unsigned char*>(GetModuleHandleW(nullptr));if(!base)return false;
    auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0||dos->e_lfanew>0x100000)return false;
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(base+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||
       nt->OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)return false;
    auto d=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    constexpr size_t needed=offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,DependentLoadFlags)+sizeof(WORD);
    if(!d.VirtualAddress||d.Size<needed||d.VirtualAddress>nt->OptionalHeader.SizeOfImage||
       d.Size>nt->OptionalHeader.SizeOfImage-d.VirtualAddress)return false;
    auto config=reinterpret_cast<const IMAGE_LOAD_CONFIG_DIRECTORY64*>(base+d.VirtualAddress);
    return config->Size>=needed&&config->DependentLoadFlags==LOAD_LIBRARY_SEARCH_SYSTEM32;
}
static std::wstring lower(std::wstring v){for(auto&c:v)if(c>=L'A'&&c<=L'Z')c+=32;return v;}
static void part_ok(const std::wstring& s) {
    require(!s.empty()&&s.size()<=96&&s.front()!=L'.'&&s.back()!=L'.');
    for(auto c:s)require((c>=L'0'&&c<=L'9')||(c>=L'A'&&c<=L'Z')||(c>=L'a'&&c<=L'z')||c==L'.'||c==L'_'||c==L'-');
    auto base=lower(s.substr(0,s.find(L'.')));
    require(base!=L"nul"&&base!=L"con"&&base!=L"prn"&&base!=L"aux");
    require(!(base.size()==4&&(base.substr(0,3)==L"com"||base.substr(0,3)==L"lpt")&&base[3]>=L'0'&&base[3]<=L'9'));
}
struct Layout {
    std::map<std::wstring,std::string> files;
    std::set<std::wstring> dirs;
    Layout(const Entry* entries,size_t n){
        require(n&&n<=4096&&entries);
        for(size_t i=0;i<n;++i){
            require(entries[i].relative&&entries[i].sha);
            std::wstring path=lower(entries[i].relative);std::string hash=entries[i].sha;
            require(!path.empty()&&path.size()<=512&&hash.size()==64);
            for(char c:hash)require((c>='0'&&c<='9')||(c>='a'&&c<='f'));
            size_t start=0,depth=0;
            while(true){auto sep=path.find(L'/',start);part_ok(path.substr(start,sep==path.npos?sep:sep-start));
                require(++depth<=16);if(sep==path.npos)break;
                dirs.insert(path.substr(0,sep));start=sep+1;}
            require(files.emplace(path,hash).second);
        }
        require(files.count(L"pi-broker.exe")==1&&dirs.size()<=1024);
        for(const auto& d:dirs)require(!files.count(d));
    }
};

// Current object only. Inherit-only ACEs don't grant rights on this object.
// All existing descendants are checked individually. No ACL changes are made.
struct ProtectedACL {
    void operator()(HANDLE h)const{ inspect(h,false); }
    static void ancestor(HANDLE h){ inspect(h,true); }
    static void inspect(HANDLE h,bool ancestor_only){
        PSECURITY_DESCRIPTOR sd=nullptr;PSID owner=nullptr;PACL acl=nullptr;
        require(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                                &owner,nullptr,&acl,nullptr,&sd)==ERROR_SUCCESS);
        struct Free{void* p;~Free(){if(p)LocalFree(p);}} free_sd{sd};
        validate(owner,acl,ancestor_only);
    }
    static void validate(PSID owner,PACL acl,bool ancestor_only=false){
        require(owner&&IsValidSid(owner)&&acl&&IsValidAcl(acl)&&acl->AceCount<=1024);
        struct Free{void* p;~Free(){if(p)LocalFree(p);}};
        PSID ti=nullptr;require(ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&ti)!=FALSE);
        Free free_ti{ti};
        auto trusted=[ti](PSID sid){return IsWellKnownSid(sid,WinLocalSystemSid)||IsWellKnownSid(sid,WinBuiltinAdministratorsSid)||EqualSid(sid,ti);};
        require(trusted(owner));
        // An ancestor outside Program Files may allow creating new sibling names,
        // never deleting existing children, rewriting attributes/ACLs or taking ownership.
        const DWORD read_only=FILE_GENERIC_READ|FILE_GENERIC_EXECUTE|GENERIC_READ|GENERIC_EXECUTE|
                              (ancestor_only?(FILE_ADD_FILE|FILE_ADD_SUBDIRECTORY):0u);
        for(DWORD i=0;i<acl->AceCount;++i){
            void* ptr=nullptr;require(GetAce(acl,i,&ptr)&&ptr);auto hdr=static_cast<ACE_HEADER*>(ptr);
            if(hdr->AceFlags&INHERIT_ONLY_ACE)continue;
            if(hdr->AceType==ACCESS_DENIED_ACE_TYPE)continue;
            require(hdr->AceType==ACCESS_ALLOWED_ACE_TYPE&&hdr->AceSize>=16);
            auto ace=static_cast<ACCESS_ALLOWED_ACE*>(ptr);PSID sid=&ace->SidStart;
            require(IsValidSid(sid)&&GetLengthSid(sid)<=hdr->AceSize-8u);
            require(trusted(sid)||(ace->Mask&~read_only)==0);
        }
    }
};

static void verify_shape(HANDLE h,bool dir){
    FILE_STANDARD_INFO s{};FILE_ATTRIBUTE_TAG_INFO a{};
    require(GetFileInformationByHandleEx(h,FileStandardInfo,&s,sizeof(s))&&
            GetFileInformationByHandleEx(h,FileAttributeTagInfo,&a,sizeof(a)));
    require(!s.DeletePending&&!!s.Directory==dir&&(dir||s.NumberOfLinks==1));
    require(!(a.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_ENCRYPTED)));
}
static void streams(HANDLE h,bool dir){
    alignas(FILE_STREAM_INFO) std::array<unsigned char,8192> buf{};
    if(!GetFileInformationByHandleEx(h,FileStreamInfo,buf.data(),DWORD(buf.size()))){
        require(dir&&GetLastError()==ERROR_HANDLE_EOF);return;
    }
    const size_t head=offsetof(FILE_STREAM_INFO,StreamName);
    size_t off=0;
    for(;;){
        require(off+head<=buf.size());auto p=reinterpret_cast<FILE_STREAM_INFO*>(buf.data()+off);
        require(!(p->StreamNameLength%2)&&p->StreamNameLength<=buf.size()-off-head);
        std::wstring n(p->StreamName,p->StreamNameLength/sizeof(wchar_t));
        require(n==L"::$DATA"||(dir&&n==L"::$INDEX_ALLOCATION"));
        if(!p->NextEntryOffset)break;
        require(p->NextEntryOffset>=head+p->StreamNameLength&&p->NextEntryOffset%8==0&&p->NextEntryOffset<buf.size()-off);
        off+=p->NextEntryOffset;
    }
}
static Handle relative(HANDLE parent,const std::wstring& name,bool dir){
    // Name is one component, never an absolute NT path. Caller holds the parent.
    require(!name.empty()&&name.size()<=255&&name!=L"."&&name!=L".."&&name.find_first_of(L"\\/:") == name.npos);
    auto nt=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));require(nt);
    UNICODE_STRING us{};us.Length=static_cast<USHORT>(name.size()*sizeof(wchar_t));us.MaximumLength=us.Length;us.Buffer=const_cast<PWSTR>(name.data());
    OBJECT_ATTRIBUTES oa{};InitializeObjectAttributes(&oa,&us,OBJ_CASE_INSENSITIVE,parent,nullptr);
    IO_STATUS_BLOCK io{};HANDLE out=nullptr;
    const DWORD access=SYNCHRONIZE|READ_CONTROL|FILE_READ_ATTRIBUTES|(dir?FILE_LIST_DIRECTORY:FILE_READ_DATA);
    const ULONG opts=FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|(dir?FILE_DIRECTORY_FILE:FILE_NON_DIRECTORY_FILE);
    require(nt(&out,access,&oa,&io,nullptr,0,FILE_SHARE_READ,FILE_OPEN,opts,nullptr,0)>=0&&out);
    Handle held(out);verify_shape(held.h,dir);return held;
}
static std::string digest(HANDLE h,uint64_t &total){
    LARGE_INTEGER size{};require(GetFileSizeEx(h,&size)&&size.QuadPart>=0&&size.QuadPart<=512LL*1024*1024);
    total+=uint64_t(size.QuadPart);require(total<=512ULL*1024*1024);
    BCRYPT_ALG_HANDLE alg=nullptr;require(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0);
    struct Alg{BCRYPT_ALG_HANDLE h;~Alg(){BCryptCloseAlgorithmProvider(h,0);}} close_alg{alg};
    BCRYPT_HASH_HANDLE hash=nullptr;require(BCryptCreateHash(alg,&hash,nullptr,0,nullptr,0,0)>=0);
    struct Hash{BCRYPT_HASH_HANDLE h;~Hash(){BCryptDestroyHash(h);}} close_hash{hash};
    std::array<unsigned char,65536> bytes{};DWORD got=0;uint64_t count=0;
    do{
        require(ReadFile(h,bytes.data(),DWORD(bytes.size()),&got,nullptr)!=FALSE);
        if(got){count+=got;require(count<=uint64_t(size.QuadPart)&&BCryptHashData(hash,bytes.data(),got,0)>=0);}
    }while(got);
    require(count==uint64_t(size.QuadPart));std::array<unsigned char,32> out{};require(BCryptFinishHash(hash,out.data(),32,0)>=0);
    std::string result;for(auto c:out){result+="0123456789abcdef"[c>>4];result+="0123456789abcdef"[c&15];}return result;
}
template<class ACL>
static Lease check_tree(Handle root,const Entry* pin,size_t count,ACL acl){
    Layout layout(pin,count);std::set<std::wstring> seen;uint64_t total=0;
    verify_shape(root.h,true);acl(root.h);streams(root.h,true);
    Lease lease;lease.handles.push_back(std::move(root));
    auto walk=[&](auto&& recurse,HANDLE dir,const std::wstring& parent)->void{
        alignas(FILE_ID_BOTH_DIR_INFO) std::array<unsigned char,16384> buf{};
        for(;;){
            if(!GetFileInformationByHandleEx(dir,FileIdBothDirectoryInfo,buf.data(),DWORD(buf.size()))){
                require(GetLastError()==ERROR_NO_MORE_FILES);break;}
            size_t off=0;const size_t head=offsetof(FILE_ID_BOTH_DIR_INFO,FileName);
            for(;;){
                require(off+head<=buf.size());auto item=reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buf.data()+off);
                DWORD len=item->FileNameLength;require(len&&!(len%2)&&len<=buf.size()-off-head);
                std::wstring name(item->FileName,len/sizeof(wchar_t));
                if(name!=L"."&&name!=L".."){
                    part_ok(name);std::wstring key=parent+lower(name);bool sub=(item->FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
                    require(!(item->FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&seen.insert(key).second);
                    require(sub?layout.dirs.count(key)==1:layout.files.count(key)==1);
                    Handle child=relative(dir,name,sub);acl(child.h);streams(child.h,sub);HANDLE kept=child.h;
                    lease.handles.push_back(std::move(child));
                    if(sub)recurse(recurse,kept,key+L"/");else require(digest(kept,total)==layout.files.at(key));
                }
                if(!item->NextEntryOffset)break;
                require(item->NextEntryOffset>=head+len&&item->NextEntryOffset%8==0&&item->NextEntryOffset<buf.size()-off);
                off+=item->NextEntryOffset;
            }
        }
    };
    walk(walk,lease.handles[0].h,L"");require(seen.size()==layout.files.size()+layout.dirs.size());return lease;
}

#ifdef PI_NATIVE_EMBED_FOR_TEST
// This function and the alternative test ACL policy aren't present in the production executable.
static Handle open_fixture_root(const wchar_t* p){
    Handle h(CreateFileW(p,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));require(h.valid());return h;
}
#else
// The pinned directory is never taken from caller input, env, CWD or the user's registry.
static Lease hold_release(const Entry* pin,size_t count){
    PWSTR raw=nullptr;auto hr=SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DONT_VERIFY,nullptr,&raw);
    struct Mem{PWSTR p;~Mem(){CoTaskMemFree(p);}} mem{raw};require(SUCCEEDED(hr)&&raw);
    std::wstring path=raw;require(path.size()>3&&path[1]==L':'&&path[2]==L'\\'&&
                                 ((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')));
    std::wstring drive=path.substr(0,3);require(GetDriveTypeW(drive.c_str())==DRIVE_FIXED);
    wchar_t guid[MAX_PATH+1]{};require(GetVolumeNameForVolumeMountPointW(drive.c_str(),guid,MAX_PATH)!=FALSE);
    Handle volume(CreateFileW(guid,FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|READ_CONTROL,FILE_SHARE_READ,
                              nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));require(volume.valid());
    wchar_t fsname[64]{};require(GetVolumeInformationByHandleW(volume.h,nullptr,0,nullptr,nullptr,nullptr,fsname,64)&&wcscmp(fsname,L"NTFS")==0);
    verify_shape(volume.h,true);ProtectedACL::ancestor(volume.h);
    Lease parents;parents.handles.push_back(std::move(volume));size_t start=3;
    while(start<path.size()){
        size_t end=path.find(L'\\',start);auto component=path.substr(start,end==path.npos?end:end-start);
        Handle d=relative(parents.handles.back().h,component,true);if(end!=path.npos)ProtectedACL::ancestor(d.h);
        parents.handles.push_back(std::move(d));
        if(end==path.npos)break;start=end+1;
    }
    ProtectedACL acl;acl(parents.handles.back().h);
    Handle pi=relative(parents.handles.back().h,L"Pi",true);acl(pi.h);parents.handles.push_back(std::move(pi));
    auto tree=check_tree(relative(parents.handles.back().h,L"Broker",true),pin,count,acl);
    for(auto& parent:parents.handles)tree.handles.push_back(std::move(parent));
    return tree;
}
#endif
} // namespace pi

#if !defined(PI_NATIVE_EMBED_FOR_TEST) && !defined(PI_SINGLE_ARTIFACT)
int wmain(int argc,wchar_t**){
    if(argc!=1){fputs("usage: pi-broker-bootstrap\n",stderr);return 64;}
    if(!pi::system32_imports_flag()||!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)){puts("unavailable: native loader policy");return 78;}
#if defined(PI_USE_TRUSTED_RELEASE_PIN)
    static const pi::Entry release[]={
#include <pi_broker_release_pin.inc>
    };
#if !defined(PI_BROKER_PIN_ROLE_RELEASE) || PI_BROKER_PIN_ROLE_RELEASE != 1 || defined(PI_BROKER_PIN_ROLE_FIXTURE)
#error Missing independently issued release-purpose pin; fixture provenance is never accepted.
#endif
    try{
        auto lease=pi::hold_release(release,sizeof(release)/sizeof(release[0]));
        // Never start Python here: child-side DLL/runtime search isolation and
        // authenticated same-account handoff remain independent prerequisites.
        // SetDefaultDllDirectories affects THIS process, not its future child.
        puts("release bytes verified; unavailable: child loader and peer not attested");return 78;
    }catch(...){puts("unavailable: protected release verification failed");return 78;}
#else
    puts("unavailable: independently pinned release not provisioned");return 78;
#endif
}
#endif

