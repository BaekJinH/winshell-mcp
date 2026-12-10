#!/usr/bin/env node
// register-merge.mjs <configPath> <serverName> <serverJsonFile> [--dry-run]
// Sets mcpServers[serverName] in a JSON config without ConvertTo-Json (PS 5.1 depth truncation).
// Fails closed: on any problem exit 1 and leave the config file untouched.
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";

const readJson = (p) => JSON.parse(readFileSync(p, "utf8").replace(/^﻿/, ""));
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

export function merge(configPath, serverName, entry, dryRun) {
  let before = {};
  if (existsSync(configPath)) {
    before = readJson(configPath);
    if (!isObj(before)) throw new Error("config root is not a JSON object");
  }
  if (before.mcpServers !== undefined && !isObj(before.mcpServers)) throw new Error("mcpServers is not a JSON object");
  const next = structuredClone(before);
  if (next.mcpServers === undefined) next.mcpServers = {};
  next.mcpServers[serverName] = entry;
  if (dryRun) return { changed: !isDeepStrictEqual(before, next), planned: entry };
  const text = JSON.stringify(next, null, 2) + "\n";
  const reread = JSON.parse(text);
  for (const k of Object.keys(before)) {
    if (k === "mcpServers") continue;
    if (!isDeepStrictEqual(reread[k], before[k])) throw new Error(`top-level key changed: ${k}`);
  }
  for (const k of Object.keys(before.mcpServers || {})) {
    if (k === serverName) continue;
    if (!isDeepStrictEqual(reread.mcpServers[k], before.mcpServers[k])) throw new Error(`other server changed: ${k}`);
  }
  if (!isDeepStrictEqual(reread.mcpServers[serverName], entry)) throw new Error("new entry mismatch");
  const changed = !isDeepStrictEqual(before, next);
  if (changed) {
    mkdirSync(dirname(configPath), { recursive: true });
    writeFileSync(configPath, text, { encoding: "utf8" }); // Node writes no BOM
    const verify = readJson(configPath); // re-read what is on disk
    if (!isDeepStrictEqual(verify, next)) throw new Error("on-disk content differs from planned");
  }
  return { changed, planned: entry };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const dry = args.includes("--dry-run");
  const [configPath, serverName, serverFile] = args.filter((a) => a !== "--dry-run");
  try {
    if (!configPath || !serverName || !serverFile) throw new Error("usage: register-merge.mjs <configPath> <serverName> <serverJsonFile> [--dry-run]");
    const entry = readJson(serverFile);
    if (!isObj(entry)) throw new Error("server JSON is not an object");
    const r = merge(configPath, serverName, entry, dry);
    console.log(`${dry ? "[dry-run] would set" : r.changed ? "[ok] set" : "[ok] already set"} mcpServers.${serverName} = ${JSON.stringify(r.planned)}`);
  } catch (e) {
    console.error(`[FAIL] ${e.message}`);
    process.exit(1);
  }
}
