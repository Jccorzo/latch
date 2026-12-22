"use strict";
// Starts one of the two programs with this process's arguments and streams,
// and ends the way it ended.

const { spawn } = require("node:child_process");
const { ensure, programPath } = require("./install");

module.exports = async function run(name) {
  try {
    await ensure();
  } catch (error) {
    console.error(`${name}: ${error.message}`);
    process.exit(1);
  }
  const child = spawn(programPath(name), process.argv.slice(2), { stdio: "inherit" });
  // Ctrl-C reaches the program by itself, since it is in the same terminal;
  // this process only has to wait for it. Other signals are passed on.
  process.on("SIGINT", () => {});
  for (const signal of ["SIGTERM", "SIGHUP"]) process.on(signal, () => child.kill(signal));
  child.on("error", (error) => {
    console.error(`${name}: ${error.message}`);
    process.exit(1);
  });
  child.on("exit", (code, signal) => {
    if (signal) {
      process.removeAllListeners(signal);
      process.kill(process.pid, signal);
    } else {
      process.exit(code);
    }
  });
};
