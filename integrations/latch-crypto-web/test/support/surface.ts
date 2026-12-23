// The surface of the bindings as UniFFI describes it for Swift and Kotlin
// (dist/surface.json, written by the build from the built library of
// latch-crypto-ffi), and a check of a JavaScript value against it.

import fs from "node:fs";
import path from "node:path";
import { packageDir } from "./env.ts";

export type Kind =
  | "string"
  | "bytes"
  | "u64"
  | "u32"
  | "u16"
  | "boolean"
  | { optional: Kind }
  | { list: Kind }
  | { named: string };

export interface Field {
  name: string;
  rust_name: string;
  type: Kind;
  optional: boolean;
}

export interface Case {
  name: string;
  fields: Field[];
}

export type Named =
  | { shape: "record"; fields: Field[] }
  | { shape: "enumeration"; cases: Case[] }
  | { shape: "union"; cases: Case[] };

export interface Surface {
  functions: { name: string; entry: "main" | "testing"; args: Field[]; returns: Kind; throws: boolean }[];
  types: Record<string, Named>;
  errors: { code: string }[];
  absent: Record<string, string>;
}

export const surface = JSON.parse(fs.readFileSync(path.join(packageDir, "dist", "surface.json"), "utf8")) as Surface;

function fields(fields: Field[], value: Record<string, unknown>, extra: string[], where: string): string | undefined {
  for (const key of Object.keys(value)) {
    if (!extra.includes(key) && !fields.some((field) => field.name === key)) {
      return `${where}.${key}: not a field`;
    }
  }
  for (const field of fields) {
    const inner = value[field.name];
    if (inner === undefined) {
      if (!field.optional) return `${where}.${field.name}: missing`;
      continue;
    }
    const problem = mismatch(field.type, inner, `${where}.${field.name}`);
    if (problem) return problem;
  }
  return undefined;
}

/**
 * Says where `value` is not of the type `kind`, or returns undefined when
 * it is. Strict the way the declared TypeScript types are: no extra
 * property, a `bigint` for a 64-bit value, a plain `Uint8Array` for bytes.
 */
export function mismatch(kind: Kind, value: unknown, where = "value"): string | undefined {
  if (typeof kind === "string") {
    switch (kind) {
      case "string":
        return typeof value === "string" ? undefined : `${where}: not a string`;
      case "boolean":
        return typeof value === "boolean" ? undefined : `${where}: not a boolean`;
      case "bytes":
        return value instanceof Uint8Array && Object.getPrototypeOf(value) === Uint8Array.prototype
          ? undefined
          : `${where}: not a Uint8Array`;
      case "u64":
        return typeof value === "bigint" && value >= 0n && value < 2n ** 64n ? undefined : `${where}: not a 64-bit bigint`;
      case "u32":
      case "u16": {
        const max = kind === "u32" ? 2 ** 32 : 2 ** 16;
        return typeof value === "number" && Number.isInteger(value) && value >= 0 && value < max
          ? undefined
          : `${where}: not a whole number in range`;
      }
    }
  }
  if ("optional" in kind) {
    return value === undefined ? undefined : mismatch(kind.optional, value, where);
  }
  if ("list" in kind) {
    if (!Array.isArray(value)) return `${where}: not an array`;
    for (const [index, item] of value.entries()) {
      const problem = mismatch(kind.list, item, `${where}[${index}]`);
      if (problem) return problem;
    }
    return undefined;
  }
  const named = surface.types[kind.named];
  if (!named) return `${where}: ${kind.named} is not a type of the surface`;
  if (named.shape === "enumeration") {
    return named.cases.some((item) => item.name === value) ? undefined : `${where}: not a case of ${kind.named}`;
  }
  if (typeof value !== "object" || value === null || Object.getPrototypeOf(value) !== Object.prototype) {
    return `${where}: not a plain object`;
  }
  const object = value as Record<string, unknown>;
  if (named.shape === "record") {
    return fields(named.fields, object, [], where);
  }
  const which = named.cases.find((item) => item.name === object.type);
  if (!which) return `${where}.type: not a case of ${kind.named}`;
  return fields(which.fields, object, ["type"], where);
}
