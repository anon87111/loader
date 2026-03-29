// net_interfaces.h
#pragma once
#include <windows.h>
#include <oaidl.h>

// Minimal _AppDomain interface
MIDL_INTERFACE("05F696DC-2B29-3663-AD8B-C4389CF2A713")
IAppDomain : public IUnknown{
public:
    // Pad vtable to reach the methods we need
    // IDispatch methods (slots 3-6)
    virtual HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT, LCID, ITypeInfo**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID, LPOLESTR*, UINT, LCID, DISPID*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Invoke(DISPID, REFIID, LCID, WORD, DISPPARAMS*, VARIANT*, EXCEPINFO*, UINT*) = 0;

    // _AppDomain methods - slots 7 onward
    virtual HRESULT STDMETHODCALLTYPE get_ToString(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Equals(VARIANT, VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetHashCode(long*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetType(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE InitializeLifetimeService(VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetLifetimeService(VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Evidence(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_DomainUnload(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_DomainUnload(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_AssemblyLoad(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_AssemblyLoad(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_ProcessExit(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_ProcessExit(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_TypeResolve(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_TypeResolve(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_ResourceResolve(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_ResourceResolve(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_AssemblyResolve(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_AssemblyResolve(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_UnhandledException(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_UnhandledException(IUnknown*) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly(IUnknown*, int, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_2(IUnknown*, int, BSTR, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_3(IUnknown*, int, BSTR, IUnknown*, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_4(IUnknown*, int, IUnknown*, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_5(IUnknown*, int, IUnknown*, BSTR, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_6(IUnknown*, int, IUnknown*, BSTR, IUnknown*, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_7(IUnknown*, int, BSTR, IUnknown*, IUnknown*, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_8(IUnknown*, int, BSTR, IUnknown*, IUnknown*, VARIANT_BOOL, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DefineDynamicAssembly_9(IUnknown*, int, BSTR, IUnknown*, IUnknown*, IUnknown*, VARIANT_BOOL, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateInstance(BSTR, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateInstanceFrom(BSTR, BSTR, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateInstance_2(BSTR, BSTR, SAFEARRAY*, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateInstanceFrom_2(BSTR, BSTR, SAFEARRAY*, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateInstance_3(BSTR, BSTR, VARIANT_BOOL, int, IUnknown*, SAFEARRAY*, IUnknown*, IUnknown*, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateInstanceFrom_3(BSTR, BSTR, VARIANT_BOOL, int, IUnknown*, SAFEARRAY*, IUnknown*, IUnknown*, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Load(IUnknown*, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE Load_2(BSTR, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE Load_3(SAFEARRAY* rawAssembly, IUnknown** ppAssembly) = 0;
};

// Minimal _Assembly interface
MIDL_INTERFACE("17156360-2F1A-384A-BC52-FDE93C215C5B")
IAssembly : public IUnknown{
public:
    virtual HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT, LCID, ITypeInfo**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID, LPOLESTR*, UINT, LCID, DISPID*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Invoke(DISPID, REFIID, LCID, WORD, DISPPARAMS*, VARIANT*, EXCEPINFO*, UINT*) = 0;

    virtual HRESULT STDMETHODCALLTYPE get_ToString(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Equals(VARIANT, VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetHashCode(long*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetType(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_CodeBase(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_EscapedCodeBase(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetName(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetName_2(VARIANT_BOOL, IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_FullName(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_EntryPoint(IUnknown** ppMethodInfo) = 0;
};

// Minimal _MethodInfo interface
MIDL_INTERFACE("FFCC1B5D-ECB8-38DD-9B01-3DC8ABC2AA5F")
IMethodInfo : public IUnknown{
public:
    virtual HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT, LCID, ITypeInfo**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID, LPOLESTR*, UINT, LCID, DISPID*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Invoke_OnDispatch(DISPID, REFIID, LCID, WORD, DISPPARAMS*, VARIANT*, EXCEPINFO*, UINT*) = 0;

    virtual HRESULT STDMETHODCALLTYPE get_ToString(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Equals(VARIANT, VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetHashCode(long*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetType(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_MemberType(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Name(BSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_DeclaringType(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_ReflectedType(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetCustomAttributes(IUnknown*, VARIANT_BOOL, SAFEARRAY**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetCustomAttributes_2(VARIANT_BOOL, SAFEARRAY**) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsDefined(IUnknown*, VARIANT_BOOL, VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetParameters(SAFEARRAY**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetMethodImplementationFlags(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_MethodHandle(IUnknown**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Attributes(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_CallingConvention(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Invoke_2(VARIANT, int, IUnknown*, SAFEARRAY*, VARIANT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsPublic(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsPrivate(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsFamily(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsAssembly(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsFamilyAndAssembly(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsFamilyOrAssembly(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsStatic(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsFinal(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsVirtual(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsHideBySig(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsAbstract(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsSpecialName(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsConstructor(VARIANT_BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Invoke_3(VARIANT obj, SAFEARRAY* params, VARIANT* result) = 0;
};