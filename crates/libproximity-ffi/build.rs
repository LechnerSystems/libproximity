// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn main() {
    #[cfg(feature = "csharp")]
    csharp();
}

// The generated file lives in the repository, because CI checks it against the C ABI with git diff. csbindgen
// would rewrite it on every build with the feature (--all-features included), so it is generated into OUT_DIR
// and copied over only when its content differs.
#[cfg(feature = "csharp")]
fn csharp() {
    const TARGET: &str = "../../bindings/dotnet/LibProximity/NativeMethods.g.cs";
    let out_dir = std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR for build scripts");
    let generated = std::path::Path::new(&out_dir).join("NativeMethods.g.cs");
    csbindgen::Builder::default()
        .input_extern_file("src/lib.rs")
        .input_extern_file("src/pairing.rs")
        // Not "libproximity": on Windows the native libproximity.dll would collide with the managed LibProximity.dll.
        // .NET adds the "lib" prefix and the suffix of the platform itself.
        .csharp_dll_name("proximity")
        // iOS and Mac Catalyst link the library statically into the app. A Mac Catalyst target framework
        // defines only MACCATALYST, not IOS.
        .csharp_dll_name_if("IOS || MACCATALYST", "__Internal")
        .csharp_namespace("LibProximity")
        .csharp_class_name("NativeMethods")
        .csharp_class_accessibility("internal")
        .csharp_file_header(
            "// Copyright (c) 2026 Julian Lechner\n\
             // This Source Code Form is subject to the terms of the Mozilla Public\n\
             // License, v. 2.0. If a copy of the MPL was not distributed with this\n\
             // file, You can obtain one at https://mozilla.org/MPL/2.0/.\n",
        )
        .generate_csharp_file(&generated)
        .expect("the C# file can be written to OUT_DIR");
    let new = std::fs::read(&generated).expect("the C# file in OUT_DIR can be read");
    if std::fs::read(TARGET).ok().as_deref() != Some(new.as_slice()) {
        std::fs::write(TARGET, new).expect("the C# file can be written");
    }
}
