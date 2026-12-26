// Included in w1g. The compiled digest covers the validated manifest and all
// relative names, types, NTFS identities and contents, including empty folders.
#ifndef PI_SINGLE_ARTIFACT
#error Panel support requires an individually pinned profile
#endif
using Bytes=std::vector<BYTE>;
#ifdef PI_CATALOG
// A caller-supplied digest is not a trusted manifest. Reparse the bytes read
// through the retained parent, with DTDs prohibited and no external resolver.
static void check_manifest(const BYTE* data,DWORD size) {
    require(size && size<=65536);
    auto stream=SHCreateMemStream(data,size);
    require(stream);
    struct Release {IUnknown* obj; ~Release(){obj->Release();}} release_stream{stream};
    IXmlReader* xml{};
    require(CreateXmlReader(__uuidof(IXmlReader),reinterpret_cast<void**>(&xml),nullptr)==S_OK && xml);
    Release release_xml{xml};
    require(xml->SetProperty(XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit)==S_OK &&
            xml->SetProperty(XmlReaderProperty_MaxElementDepth,32)==S_OK &&
            xml->SetInput(stream)==S_OK);
    auto attr=[&](const wchar_t* name) {
        require(xml->MoveToAttributeByName(name,nullptr)==S_OK);
        const wchar_t* value{};UINT length{};
        require(xml->GetValue(&value,&length)==S_OK && length && length<=128);
        std::wstring result(value,length);
        require(xml->MoveToElement()==S_OK);
        return result;
    };
    std::vector<std::wstring> stack;
    int hosts=0,lists=0,env=0,extensions=0,ids=0;
    XmlNodeType type{};HRESULT hr{};
    while((hr=xml->Read(&type))==S_OK) {
        if(type!=XmlNodeType_Element)continue;
        const wchar_t* text{};UINT n{},depth{};
        require(xml->GetDepth(&depth)==S_OK && depth<=stack.size() && depth<32 &&
                xml->GetNamespaceUri(&text,&n)==S_OK && !n &&
                xml->GetQualifiedName(&text,&n)==S_OK && n && n<=256);
        std::wstring tag(text,n);
        stack.resize(depth);stack.push_back(tag);
        if(!depth)require(tag==L"ExtensionManifest" && attr(L"ExtensionBundleId")==pi_single::basename);
        if(depth==1 && tag==L"ExecutionEnvironment")++env;
        if(depth==1 && tag==L"ExtensionList")++extensions;
        if(depth==2 && tag==L"Extension" && stack[1]==L"ExtensionList"){attr(L"Id");++ids;}
        if(depth==2 && tag==L"HostList" && stack[1]==L"ExecutionEnvironment")++lists;
        if(tag==L"Host") {
            require(depth==3 && stack[1]==L"ExecutionEnvironment" && stack[2]==L"HostList" &&
                    attr(L"Name")==L"AEFT");
            ++hosts;
        }
    }
    require(hr==S_FALSE && hosts==1 && lists==1 && env==1 && extensions==1 && ids && ids<=64);
}
#endif
static Bytes panel_bytes(HANDLE root) {
    std::map<std::wstring,Bytes> records;
    std::set<std::wstring> seen;
    size_t total=0;
    auto visit=[&](auto&& recurse,HANDLE dir,std::wstring prefix,unsigned depth)->void {
        require(depth<=12 && identity(dir,true).volume==pi_single::volume);
#ifndef PI_PRIVATE_TEST
        ProtectedACL{}(dir);
#endif
        alignas(FILE_ID_BOTH_DIR_INFO) BYTE buf[8192]{};
        auto kind=FileIdBothDirectoryRestartInfo;
        while(GetFileInformationByHandleEx(dir,kind,buf,sizeof(buf))) {
            kind=FileIdBothDirectoryInfo;
            size_t pos=0;
            constexpr auto head=offsetof(FILE_ID_BOTH_DIR_INFO,FileName);
            for(;;) {
                require(pos+head<=sizeof(buf));
                auto e=reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(buf+pos);
                auto len=e->FileNameLength;
                require(len && !(len%2) && len<=sizeof(buf)-pos-head);
                std::wstring name(e->FileName,len/2);
                if(name!=L"." && name!=L"..") {
                    auto safe=name;
                    require(!name.empty() && name.back()!=L' ' && name.front()!=L' ' && name.find(L" .")==name.npos);
                    if(safe.front()==L'.')safe.front()=L'_'; // validate dotfiles, retain the literal name for I/O
                    for(auto& c:safe)if(c==L' '||c==L'+'||c==L'\''||c==L'('||c==L')'||c==L'@')c=L'_';
                    part_ok(safe);
                    auto path=prefix+name;
                    require(records.size()<8192 && seen.insert(lower(path)).second);
                    bool folder=(e->FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
                    auto child=relative(dir,name,folder);
#ifndef PI_PRIVATE_TEST
                    ProtectedACL{}(child.h);
#endif
                    auto id=identity(child.h,folder);
                    require(id.volume==pi_single::volume && sizeof(id)==24);
                    LARGE_INTEGER size{};
                    require(folder || GetFileSizeEx(child.h,&size));
                    require(size.QuadPart>=0 && size.QuadPart<=33554432);
                    DWORD bytes=DWORD(size.QuadPart);
                    total+=path.size()+30+bytes;
                    require(total<=33554432);
                    auto& row=records[path];
                    for(auto c:path)row.push_back(BYTE(c));
                    row.push_back(0);row.push_back(BYTE(folder));
                    auto append=[&](const auto& value) {
                        auto p=reinterpret_cast<const BYTE*>(&value);
                        row.insert(row.end(),p,p+sizeof(value));
                    };
                    append(id);append(bytes);
#ifdef PI_CATALOG
                    if(path==L"CSXS/manifest.xml")require(!folder && bytes);
#endif
                    if(folder)recurse(recurse,child.h,path+L"/",depth+1);
                    else if(bytes) {
                        DWORD got{};
                        auto at=row.size();row.resize(at+bytes);
                        require(ReadFile(child.h,row.data()+at,bytes,&got,nullptr) && got==bytes);
#ifdef PI_CATALOG
                        if(path==L"CSXS/manifest.xml")check_manifest(row.data()+at,bytes);
#endif
                    }
                }
                if(!e->NextEntryOffset)break;
                require(e->NextEntryOffset>=head+len && e->NextEntryOffset<=sizeof(buf)-pos);
                pos+=e->NextEntryOffset;
            }
        }
        require(GetLastError()==ERROR_NO_MORE_FILES);
    };
    visit(visit,root,L"",0);
    require(records.count(L"CSXS/manifest.xml") && total==pi_single::bytes);
    Bytes result;result.reserve(total);
    for(auto& row:records)result.insert(result.end(),row.second.begin(),row.second.end());
    return result;
}

static State panel_state(HANDLE parent,HANDLE dir) {
    auto data=panel_bytes(dir);
    BCRYPT_ALG_HANDLE alg{};
    require(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)==0);
    BYTE sum[32]{};
    auto status=BCryptHash(alg,nullptr,0,data.data(),ULONG(data.size()),sum,32);
    BCryptCloseAlgorithmProvider(alg,0);
    require(status==0);
    std::string hex;
    for(auto b:sum) {
        hex+="0123456789abcdef"[b>>4];
        hex+="0123456789abcdef"[b&15];
    }
    require(hex==pi_single::sha);
    FILE_BASIC_INFO info{};
    require(GetFileInformationByHandleEx(dir,FileBasicInfo,&info,sizeof(info)));
    return {identity(parent,true),identity(dir,true),data.size(),info.CreationTime.QuadPart,
            info.LastWriteTime.QuadPart,info.FileAttributes,hex};
}
