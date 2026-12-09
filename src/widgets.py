"""Widgets the SDK cannot describe yet, written as their specs."""

from app import CAP


class _Act:
    """A button this SDK cannot describe yet: one that asks before it runs
    (`confirm`), or one that closes the pop-up it is in (`dismiss`)."""

    def __init__(self, text, method="", args=None, primary=False, confirm=None,
                 dismiss=False):
        self.text, self.method, self.args = text, method, args
        self.primary, self.confirm, self.dismiss = primary, confirm, dismiss

    def to_spec(self):
        spec = {"kind": "button", "text": self.text,
                "style": "primary" if self.primary else "default", "enabled": True,
                "action": {"capability": CAP, "method": self.method}}
        if self.args:
            spec["args"] = self.args
        if self.confirm:
            spec["confirm"] = self.confirm
        if self.dismiss:
            spec["dismiss"] = True
        return spec


class _Locked:
    """A widget with settings added to its spec here rather than passed to the
    SDK: a field read-only while a checkbox is ticked (`locked_by`), a terminal
    that fills the window (`fill`). On a Limen whose SDK predates a setting, the
    widget is drawn without it rather than failing."""

    def __init__(self, widget, box, **more):
        self.widget, self.box, self.more = widget, box, more

    def to_spec(self):
        spec = self.widget.to_spec()
        if self.box:
            spec["locked_by"] = self.box
        spec.update(self.more)
        return spec


def _with_notice(spec, level, text):
    spec["notice"] = {"level": level, "text": text}
    return spec
