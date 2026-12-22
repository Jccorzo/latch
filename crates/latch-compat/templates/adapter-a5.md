<!-- expected -->
Approvals come from the hooks of the agents that run in the panes of {{name}}. A bridge adds the desktop alerts of {{name}} itself: while you are away, an alert is sent on to the phone.
<!-- setup -->
1. Install Latch and run `latch init`. It adds the hooks to the settings of each supported agent it finds.
2. Run `latch pair` and scan the code with your phone.
3. Open a new pane in {{name}} and start the agent there.
4. Run `latch away on`, ask the agent to run a harmless command, and look for the request on your phone.
