// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn main() {
    #[cfg(feature = "csharp")]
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
        .generate_csharp_file("../../bindings/dotnet/LibProximity/NativeMethods.g.cs")
        .expect("the C# file can be written");
}
