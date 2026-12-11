fn main() {
    println!("cargo:rerun-if-changed=assets/tunneldesk.ico");
    let mut res = winresource::WindowsResource::new();
    res.set_icon_with_id("assets/tunneldesk.ico", "1");
    res.set("ProductName", "TunnelDesk");
    res.set(
        "FileDescription",
        "TunnelDesk - Gestor nativo de túneles SSH para Windows",
    );
    res.compile()
        .expect("No se pudo compilar el recurso de icono de Windows");
}
