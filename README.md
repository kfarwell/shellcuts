# shellcuts

Shell wrapper with clickable shortcuts.

![screenshot](screenshot.png)

## Usage

```
shellcuts -t "First shortcut" -c "first-command" \
          -t "Second shortcut" -c "second-command" \
          [COMMAND]
```

Clicking a button runs its command in the shell.

If a trailing `COMMAND` is provided, shellcuts wraps it instead of `$SHELL`.

- Press `Ctrl-^` to toggle mouse.
- Press `Ctrl-d` to exit.
- Press `Ctrl-\` to emergency-exit.

Set `SHELLCUTS_DEBUG=1` to log diagnostics to `/tmp/shellcuts.log`.
