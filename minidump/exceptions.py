
class MinidumpException(Exception):
	"""Generic Exception from minidump module"""
	pass

class MinidumpHeaderSignatureMismatchException(Exception):
	"""Header signature was not correct"""
	pass

class MinidumpHeaderFlagsException(Exception):
	"""Header flags value was not correct"""
	pass

class MinidumpExportError(MinidumpException):
	"""Base class for errors raised while exporting a minidump subset."""
	pass

class MinidumpHeaderError(MinidumpExportError):
	"""The minidump file header (magic or basic layout) is invalid."""
	pass

class MinidumpStructureError(MinidumpExportError):
	"""A required directory entry, stream or descriptor cannot be parsed."""
	pass

class MinidumpUnknownThreadError(MinidumpExportError):
	"""A requested thread id is not present in the source dump."""
	pass

class MinidumpMissingMemoryError(MinidumpExportError):
	"""Some required virtual address has no complete source of bytes."""
	pass

class MinidumpConflictError(MinidumpExportError):
	"""Two complete sources disagree about the value of a required byte."""
	pass
