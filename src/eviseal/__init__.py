"""eviSeal: digital evidence intake, custody records and transfer verification.

The package has four layers. ``eviseal.core`` holds the record formats and
algorithms that the central server and the companion CLI share. ``eviseal.server``
is the central backend. ``eviseal.frontend`` is the Streamlit web app, which
reaches the backend only through ``eviseal.client``. ``eviseal.cli`` is the
companion CLI that a receiving team runs offline. docs/architecture.md explains
the layers and the import rules that CI enforces between them.

Owner: Faisal Alhisan (@kwmx)
"""

__version__ = "0.1.0"
