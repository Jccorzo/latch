<!-- expected -->
The Latch daemon runs without a screen in the container or virtual machine where the agent runs, and treats you as always away. This relies on {{name}} letting you install software there and on that machine being allowed to open connections to the internet.
<!-- setup -->
1. Add Latch to the image or start-up script of the machine where {{name}} runs its agents.
2. Pair it once with a one-time token.
3. Start the daemon there with `latchd --headless`.
4. Ask the agent to run a harmless command, and look for the request on your phone.
