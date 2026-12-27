declare namespace WebAssembly {
  class Memory {
    readonly buffer: ArrayBuffer;
  }
  interface ModuleImportDescriptor {
    module: string;
    name: string;
    kind: string;
  }
  class Module {
    constructor(bytes: Uint8Array | ArrayBuffer);
    static imports(moduleObject: Module): ModuleImportDescriptor[];
  }
  class Instance {
    constructor(module: Module, importObject?: Record<string, unknown>);
    readonly exports: Record<string, unknown>;
  }
}
