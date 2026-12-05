"""The module name E15's plugin loader imports: ``pronis_senses.plugin``.

Importing it registers the `senses` channel in ``ChannelRegistry``. Add it to
the engine's config as::

    [plugins]
    modules = ["pronis_senses.plugin"]
"""

from __future__ import annotations

from pronis_senses.channel import CHANNEL_ID, SensesChannel, attach_triage

__all__ = ["CHANNEL_ID", "SensesChannel", "attach_triage"]
