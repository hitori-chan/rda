"""rda's IDA plugin: the database open in IDA's GUI registers with
ida-nexus, so rda (and any nexus client) works on it through this IDA
instead of refusing it. Installed by `rda gui install`; it does nothing in
idat or idalib (ida-nexus's own workers)."""

import ida_idaapi
import ida_kernwin

OWNER = "rda"


class RdaNexusPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX | ida_idaapi.PLUGIN_HIDE
    comment = "Shares this database with rda through ida-nexus"
    help = "rda: `rda status` lists the IDA processes it can reach"
    wanted_name = "rda (ida-nexus)"
    wanted_hotkey = ""

    def init(self):
        try:
            from ida_nexus import plugin as nexus
        except ImportError as e:
            ida_kernwin.msg(
                f"[{OWNER}] ida-nexus is not installed for this IDA's Python ({e}): rda can't share the database\n"
            )
            return ida_idaapi.PLUGIN_SKIP
        try:
            if not nexus.init(owner=OWNER):
                return ida_idaapi.PLUGIN_SKIP  # not the Qt GUI
        except Exception as e:  # noqa: BLE001 - never break IDA's startup
            ida_kernwin.msg(f"[{OWNER}] ida-nexus failed to start: {e}\n")
            return ida_idaapi.PLUGIN_SKIP
        self.nexus = nexus
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        self.nexus.run(caller=OWNER)

    def term(self):
        nexus = getattr(self, "nexus", None)
        if nexus is not None:
            nexus.term()


def PLUGIN_ENTRY():
    return RdaNexusPlugin()
