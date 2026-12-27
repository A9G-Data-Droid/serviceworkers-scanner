declare module "snappyjs" {
  export function compress(input: Uint8Array | Buffer): Uint8Array;
  export function uncompress(input: Uint8Array | Buffer): Uint8Array;
  const snappyjs: {
    compress: typeof compress;
    uncompress: typeof uncompress;
  };
  export default snappyjs;
}
