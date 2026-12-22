"use strict";
// Runs after `npm install`. A failure is reported but does not fail the
// installation of whatever else is being installed: the programs are
// downloaded again at first use.

const { ensure } = require("./install");

ensure().catch((error) => {
  console.error(`latch: ${error.message}`);
  console.error("latch: the download is tried again when you first run latch or latchd.");
});
