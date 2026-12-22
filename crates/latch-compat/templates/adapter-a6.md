<!-- expected -->
Latch runs the command-line tool inside a terminal it controls and looks for questions on the screen. This is the least exact of the adapters, because a screen can be misread. A question it does not know is sent to the phone as "the agent is waiting" and is never answered automatically.
<!-- setup -->
1. Install Latch and run `latch init`.
2. Run `latch pair` and scan the code with your phone.
3. Start the tool through Latch: `latch run -- <command>`.
4. Run `latch away on`, ask the agent to run a harmless command, and look for the request on your phone.
