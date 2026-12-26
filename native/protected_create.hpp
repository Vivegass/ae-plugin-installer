// Included inside single. Create-only relative operations, used by setup programs.
static Handle create_new(HANDLE parent,const wchar_t* name,bool dir) {
    UNICODE_STRING us{};
    us.Length=us.MaximumLength=USHORT(wcslen(name)*sizeof(wchar_t));
    us.Buffer=const_cast<PWSTR>(name);
    OBJECT_ATTRIBUTES oa{}; InitializeObjectAttributes(&oa,&us,OBJ_CASE_INSENSITIVE,parent,nullptr);
    IO_STATUS_BLOCK io{};
    HANDLE raw{};
    auto nt=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));
    DWORD access=READ_CONTROL|SYNCHRONIZE|FILE_READ_ATTRIBUTES|
        (dir?FILE_LIST_DIRECTORY|FILE_ADD_SUBDIRECTORY|FILE_ADD_FILE:FILE_WRITE_DATA|FILE_READ_DATA);
    require(nt && nt(&raw,access,&oa,&io,nullptr,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ|FILE_SHARE_WRITE,
        FILE_CREATE,FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|
        (dir?FILE_DIRECTORY_FILE:FILE_NON_DIRECTORY_FILE|FILE_WRITE_THROUGH),nullptr,0)==0 &&
        raw && io.Information==2);
    Handle f(raw);
    check_acl(raw);
    require(g::identity(raw,dir).volume==p::volume);
    return f;
}

static g::Key write_new(HANDLE parent,const wchar_t* name,const void* bytes,DWORD count) {
    auto f=create_new(parent,name,false);
    DWORD n{};
    require(WriteFile(f.h,bytes,count,&n,nullptr) && n==count && FlushFileBuffers(f.h));
    return g::identity(f.h,false);
}
