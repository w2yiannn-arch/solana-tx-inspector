/**
 * Library entry point. Importing the package must not run the CLI:
 * `main` in package.json points here, and the executable lives in
 * cli.ts behind the package `bin` entry.
 */
export * from "./format";
export * from "./programs";
export * from "./rpc";
