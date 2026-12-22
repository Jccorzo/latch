<!-- expected -->
The Latch daemon runs without a screen in the container or virtual machine where the agent runs, and treats you as always away. This relies on {{name}} letting you install software there and on that machine being allowed to open connections to the internet.
<!-- setup -->
1. Build Latch from source for the machine where {{name}} runs its agents, as `docs/install.md` says.
2. Start the daemon there with `latchd --headless`.
3. Connect the agent on that machine, in the way its own page says.
4. Run `latch pair` there and compare the code, which needs a person with a terminal on that machine.
5. Ask the agent to run a harmless command, and look for the request.
<!-- planned -->
- Pairing with a one-time token, so that a new container needs no person.
