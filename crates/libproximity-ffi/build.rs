fn main() {
    #[cfg(feature = "csharp")]
    csbindgen::Builder::default()
        .input_extern_file("src/lib.rs")
        // Not "libproximity": on Windows the native libproximity.dll would collide with the managed LibProximity.dll.
        // .NET adds the "lib" prefix and the suffix of the platform itself.
        .csharp_dll_name("proximity")
        // iOS and Mac Catalyst link the library statically into the app. A Mac Catalyst target framework
        // defines only MACCATALYST, not IOS.
        .csharp_dll_name_if("IOS || MACCATALYST", "__Internal")
        .csharp_namespace("LibProximity")
        .csharp_class_name("NativeMethods")
        .csharp_class_accessibility("internal")
        .generate_csharp_file("../../bindings/dotnet/LibProximity/NativeMethods.g.cs")
        .expect("the C# file can be written");
}
