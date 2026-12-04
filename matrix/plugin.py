"""The module name E15's plugin loader imports: ``matrix.plugin``.

Importing it registers the ``matrix-nio`` channel in ``ChannelRegistry``. Add
it to the engine's config as::

    [plugins]
    modules = ["pronis_senses.plugin", "matrix.plugin"]
"""

from __future__ import annotations

from matrix.channel import CHANNEL_ID, MatrixNioChannel

__all__ = ["CHANNEL_ID", "MatrixNioChannel"]
