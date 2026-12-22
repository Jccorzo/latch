/** The Latch extension for Pi and for omp, which is a fork of Pi. One file serves both. */
import type { ExtensionAPI as PiApi } from "@earendil-works/pi-coding-agent";
import type { ExtensionAPI as OmpApi } from "@oh-my-pi/pi-coding-agent";
import { startOmp } from "./omp.ts";
import { startPi } from "./pi.ts";

/** Only omp passes its own package to extensions. */
function isOmp(api: PiApi | OmpApi): api is OmpApi {
  return "pi" in api;
}

export default function latch(api: PiApi | OmpApi): void {
  if (isOmp(api)) startOmp(api);
  else startPi(api);
}
