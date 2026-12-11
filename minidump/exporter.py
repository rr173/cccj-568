#!/usr/bin/env python3
#
# Export a self-contained subset of a Windows x64 minidump.
#
# The original file is only used as a source of bytes.  Every RVA that ends up
# in the output is resolved while exporting, so the result can be opened on a
# machine that has never seen the original dump.
#

import os
import struct

from minidump.exceptions import (
	MinidumpExportError,
	MinidumpHeaderError,
	MinidumpStructureError,
	MinidumpUnknownThreadError,
	MinidumpMissingMemoryError,
	MinidumpConflictError,
)


# MINIDUMP_STREAM_TYPE values used by the exporter.
_THREAD_LIST_STREAM = 0x3
_MODULE_LIST_STREAM = 0x4
_MEMORY_LIST_STREAM = 0x5
_EXCEPTION_STREAM = 0x6
_SYSTEM_INFO_STREAM = 0x7
_THREAD_EX_LIST_STREAM = 0x8
_MEMORY64_LIST_STREAM = 0x9

_HEADER_SIZE = 32
_DIRECTORY_ENTRY_SIZE = 12

_THREAD_SIZE = 48
_THREAD_EX_SIZE = 64
_MEMORY_DESCRIPTOR_SIZE = 16
_MEMORY64_DESCRIPTOR_SIZE = 16
_MODULE_SIZE = 108
_EXCEPTION_STREAM_SIZE = 168

# SystemInfoStream fixed part up to CSDVersionRva.
_SYSTEM_INFO_CSD_RVA_OFFSET = 24

_AMD64 = 9


def _align(value, alignment=8):
	return (value + alignment - 1) & ~(alignment - 1)


def _u16(data, offset):
	return struct.unpack_from('<H', data, offset)[0]


def _u32(data, offset):
	return struct.unpack_from('<I', data, offset)[0]


def _u64(data, offset):
	return struct.unpack_from('<Q', data, offset)[0]


def _parse_int(value, what):
	if isinstance(value, bool):
		raise MinidumpExportError('%s must be an integer, got a boolean' % (what,))
	if isinstance(value, int):
		return value
	if isinstance(value, str):
		text = value.strip()
		if not text:
			raise MinidumpExportError('%s is empty' % (what,))
		try:
			return int(text, 0)
		except ValueError:
			raise MinidumpExportError('%s is not a valid integer: %r' % (what, value))
	raise MinidumpExportError('%s must be an integer, got %r' % (what, value))


class _StreamDirectoryEntry(object):
	__slots__ = ('stream_type', 'data_size', 'rva')

	def __init__(self, stream_type, data_size, rva):
		self.stream_type = stream_type
		self.data_size = data_size
		self.rva = rva


class _ThreadRecord(object):
	__slots__ = (
		'thread_id', 'suspend_count', 'priority_class', 'priority', 'teb',
		'stack_start', 'stack_size', 'stack_rva', 'context_size', 'context_rva',
	)

	def __init__(self):
		self.thread_id = None
		self.suspend_count = 0
		self.priority_class = 0
		self.priority = 0
		self.teb = 0
		self.stack_start = 0
		self.stack_size = 0
		self.stack_rva = 0
		self.context_size = 0
		self.context_rva = 0

	def label(self):
		return 'thread %d (0x%x)' % (self.thread_id, self.thread_id)


class _ExceptionRecord(object):
	__slots__ = ('thread_id', 'raw', 'context_size', 'context_rva')

	def __init__(self):
		self.thread_id = None
		self.raw = b''
		self.context_size = 0
		self.context_rva = 0


class _ModuleRecord(object):
	__slots__ = ('raw', 'name_blob', 'cv_blob', 'misc_blob')

	def __init__(self):
		self.raw = b''
		self.name_blob = None
		self.cv_blob = None
		self.misc_blob = None


class _Blob(object):
	__slots__ = ('data', 'offset')

	def __init__(self, data):
		self.data = data
		self.offset = None


class _Source(object):
	"""A contiguous run of virtual addresses with a complete payload in the file."""
	__slots__ = ('start', 'end', 'file_rva', 'label')

	def __init__(self, start, end, file_rva, label):
		self.start = start
		self.end = end
		self.file_rva = file_rva
		self.label = label


class _MergedRange(object):
	"""A half-open virtual address window that must appear in the output."""
	__slots__ = ('start', 'end', 'data', 'data_offset')

	def __init__(self, start, end):
		self.start = start
		self.end = end
		self.data = None
		self.data_offset = None

	@property
	def size(self):
		return self.end - self.start


class MinidumpExportResult(object):
	"""Result of :meth:`MinidumpExporter.export`.

	A result object only exists after a successful export; failures raise and
	leave no output file behind.
	"""

	__slots__ = ('output_path', 'output_size', 'thread_ids', 'memory_ranges')

	def __init__(self, output_path, output_size, thread_ids, memory_ranges):
		self.output_path = output_path
		self.output_size = output_size
		self.thread_ids = thread_ids
		self.memory_ranges = memory_ranges

	def __repr__(self):
		return '<MinidumpExportResult path=%r size=%d threads=%r>' % (
			self.output_path, self.output_size, self.thread_ids,)


class MinidumpExporter(object):
	"""Read a Windows x64 minidump and write a self-contained subset of it.

	Only the requested threads are kept, together with their original thread
	ids, stack virtual addresses and lengths, register contexts, the original
	system information, the module list (names, bases, sizes, existing debug
	identifiers) and - when it belongs to a selected thread - the exception
	record with its own context.  The global memory view of the result exposes
	only the selected stacks and the explicitly requested address ranges, byte
	for byte.

	A stack payload that extends past the end of the source file is discarded
	as a whole; the stack is then reconstructed from the global memory table
	instead.  Every required byte must have at least one *complete* source; if
	several complete sources cover the same address their bytes must agree.
	"""

	def __init__(self, source):
		self.source = source
		self.file_handle = None
		self.file_size = 0
		self.header = None
		self.directories = []
		self._threads = None
		self._modules = None
		self._exception = None
		self._memory_sources = None
		self._system_info_raw = None
		self._csd_blob = None
		self._open_source()

	def _open_source(self):
		try:
			self.file_handle = open(self.source, 'rb')
		except OSError as exc:
			raise MinidumpExportError('cannot open source minidump %r: %s' % (str(self.source), exc))
		try:
			self.file_size = os.fstat(self.file_handle.fileno()).st_size
		except OSError:
			self.file_size = 0

	def close(self):
		if self.file_handle is not None:
			try:
				self.file_handle.close()
			finally:
				self.file_handle = None

	def __enter__(self):
		return self

	def __exit__(self, exc_type, exc_value, traceback):
		self.close()

	# ------------------------------------------------------------------
	# low level source access
	# ------------------------------------------------------------------
	def _read_at(self, rva, size):
		"""Return exactly ``size`` bytes at ``rva`` or None if the file ends first."""
		if rva < 0 or size < 0 or rva > self.file_size:
			return None
		if self.file_size - rva < size:
			return None
		self.file_handle.seek(rva)
		data = self.file_handle.read(size)
		if len(data) != size:
			return None
		return data

	def _require_at(self, rva, size, what):
		data = self._read_at(rva, size)
		if data is None:
			raise MinidumpStructureError(
				'%s is truncated: bytes [0x%x, 0x%x) extend past end of file (0x%x)'
				% (what, rva, rva + size, self.file_size)
			)
		return data

	def _read_string_blob(self, rva, what):
		"""Read a complete MINIDUMP_STRING (length field plus payload)."""
		header = self._require_at(rva, 4, what)
		length = _u32(header, 0)
		payload = self._require_at(rva + 4, length, what)
		return header + payload

	# ------------------------------------------------------------------
	# header and stream directory
	# ------------------------------------------------------------------
	def parse_header(self):
		raw = self._read_at(0, _HEADER_SIZE)
		if raw is None:
			raise MinidumpHeaderError(
				'minidump header is truncated: file is 0x%x bytes, need 0x%x'
				% (self.file_size, _HEADER_SIZE)
			)
		if raw[0:4] != b'MDMP':
			raise MinidumpHeaderError(
				'bad minidump magic: expected MDMP, got %r' % (raw[0:4],)
			)

		# Signature(4) Version(4) NumberOfStreams(4) StreamDirectoryRva(4)
		# CheckSum(4) TimeDateStamp(4) Flags(8)
		version, number_of_streams, directory_rva, checksum, timestamp, flags = struct.unpack_from(
			'<IIIIIQ', raw, 4
		)

		if number_of_streams > 0x1000000:
			raise MinidumpHeaderError(
				'invalid stream directory: NumberOfStreams=%d is not plausible'
				% (number_of_streams,)
			)
		directory_size = number_of_streams * _DIRECTORY_ENTRY_SIZE
		if directory_rva < _HEADER_SIZE:
			raise MinidumpHeaderError(
				'invalid stream directory: RVA 0x%x overlaps the file header' % (directory_rva,)
			)
		if self._read_at(directory_rva, directory_size) is None:
			raise MinidumpHeaderError(
				'stream directory is truncated: bytes [0x%x, 0x%x) extend past end of file (0x%x)'
				% (directory_rva, directory_rva + directory_size, self.file_size)
			)

		self.header = {
			'version': version,
			'number_of_streams': number_of_streams,
			'directory_rva': directory_rva,
			'checksum': checksum,
			'timestamp': timestamp,
			'flags': flags,
		}
		return self.header

	def parse_directories(self):
		raw = self._require_at(
			self.header['directory_rva'],
			self.header['number_of_streams'] * _DIRECTORY_ENTRY_SIZE,
			'stream directory',
		)
		for offset in range(0, len(raw), _DIRECTORY_ENTRY_SIZE):
			stream_type, data_size, rva = struct.unpack_from('<III', raw, offset)
			# Stream types above 0xffff are MINIDUMP_USER_STREAM entries whose
			# format is client-defined and documented as ignorable.
			if stream_type > 0xffff:
				continue
			self.directories.append(_StreamDirectoryEntry(stream_type, data_size, rva))
		return self.directories

	def _streams_of_type(self, stream_type):
		return [entry for entry in self.directories if entry.stream_type == stream_type]

	def _require_stream(self, entry, name):
		return self._require_at(entry.rva, entry.data_size, name)

	def _require_single_stream(self, stream_type, name):
		entries = self._streams_of_type(stream_type)
		if not entries:
			raise MinidumpStructureError('%s is missing from the stream directory' % (name,))
		if len(entries) > 1:
			raise MinidumpStructureError(
				'%s appears %d times in the stream directory; expected exactly one'
				% (name, len(entries))
			)
		entry = entries[0]
		if entry.data_size == 0:
			raise MinidumpStructureError('%s has an empty location descriptor' % (name,))
		return self._require_stream(entry, name)

	# ------------------------------------------------------------------
	# SystemInfoStream
	# ------------------------------------------------------------------
	def parse_system_info(self):
		raw = self._require_single_stream(_SYSTEM_INFO_STREAM, 'SystemInfoStream')
		if len(raw) < 32:
			raise MinidumpStructureError(
				'SystemInfoStream is truncated: %d bytes, need at least 32' % (len(raw),)
			)
		architecture = _u16(raw, 0)
		if architecture != _AMD64:
			raise MinidumpStructureError(
				'unsupported dump architecture: SystemInfoStream ProcessorArchitecture=%d; '
				'only Windows x64 dumps (%d) are supported' % (architecture, _AMD64)
			)
		self._system_info_raw = raw
		csd_rva = _u32(raw, _SYSTEM_INFO_CSD_RVA_OFFSET)
		self._csd_blob = None
		if csd_rva:
			self._csd_blob = _Blob(self._read_string_blob(csd_rva, 'SystemInfoStream CSDVersion string'))
		return raw

	# ------------------------------------------------------------------
	# thread / module / exception parsing
	# ------------------------------------------------------------------
	def parse_threads(self):
		"""Read the thread list, preferring ThreadListStream.

		ThreadExListStream is used only when ThreadListStream is absent, since
		regular x64 dumps carry both and only ThreadListStream is the canonical
		one for the output.
		"""
		threads = []
		entries = self._streams_of_type(_THREAD_LIST_STREAM)
		if entries:
			raw = self._require_stream(entries[0], 'ThreadListStream')
			if len(raw) < 4:
				raise MinidumpStructureError('ThreadListStream is truncated: missing header')
			count = _u32(raw, 0)
			if count > (len(raw) - 4) // _THREAD_SIZE:
				raise MinidumpStructureError(
					'ThreadListStream is truncated: declares %d threads (0x%x bytes), '
					'stream only holds 0x%x bytes' % (count, 4 + count * _THREAD_SIZE, len(raw))
				)
			for index in range(count):
				threads.append(self._parse_thread_record(raw, 4 + index * _THREAD_SIZE))
		else:
			ex_entries = self._streams_of_type(_THREAD_EX_LIST_STREAM)
			if ex_entries:
				raw = self._require_stream(ex_entries[0], 'ThreadExListStream')
				if len(raw) < 4:
					raise MinidumpStructureError('ThreadExListStream is truncated: missing header')
				count = _u32(raw, 0)
				if count > (len(raw) - 4) // _THREAD_EX_SIZE:
					raise MinidumpStructureError(
						'ThreadExListStream is truncated: declares %d threads (0x%x bytes), '
						'stream only holds 0x%x bytes' % (count, 4 + count * _THREAD_EX_SIZE, len(raw))
					)
				for index in range(count):
					threads.append(self._parse_thread_record(raw, 4 + index * _THREAD_EX_SIZE))
		self._threads = threads
		return threads

	@staticmethod
	def _parse_thread_record(raw, offset):
		record = _ThreadRecord()
		record.thread_id = _u32(raw, offset)
		record.suspend_count = _u32(raw, offset + 4)
		record.priority_class = _u32(raw, offset + 8)
		record.priority = _u32(raw, offset + 12)
		record.teb = _u64(raw, offset + 16)
		# Stack is a MINIDUMP_MEMORY_DESCRIPTOR: StartOfMemoryRange(8),
		# DataSize(4), Rva(4).
		record.stack_start, record.stack_size, record.stack_rva = struct.unpack_from(
			'<QII', raw, offset + 24
		)
		# ThreadContext is a MINIDUMP_LOCATION_DESCRIPTOR: DataSize(4), Rva(4).
		record.context_size, record.context_rva = struct.unpack_from('<II', raw, offset + 40)
		return record

	def parse_modules(self):
		"""Read the module list, keeping each descriptor byte for byte."""
		modules = []
		entries = self._streams_of_type(_MODULE_LIST_STREAM)
		if not entries:
			self._modules = modules
			return modules
		raw = self._require_stream(entries[0], 'ModuleListStream')
		if len(raw) < 4:
			raise MinidumpStructureError('ModuleListStream is truncated: missing header')
		count = _u32(raw, 0)
		if count > (len(raw) - 4) // _MODULE_SIZE:
			raise MinidumpStructureError(
				'ModuleListStream is truncated: declares %d modules, stream only holds %d'
				% (count, (len(raw) - 4) // _MODULE_SIZE)
			)
		for index in range(count):
			offset = 4 + index * _MODULE_SIZE
			record = _ModuleRecord()
			record.raw = raw[offset:offset + _MODULE_SIZE]
			name_rva = _u32(record.raw, 20)
			if name_rva:
				record.name_blob = _Blob(self._read_string_blob(
					name_rva, 'name of module %d' % (index,)))
			# CvRecord is a MINIDUMP_LOCATION_DESCRIPTOR at +76, MiscRecord at
			# +84.  These carry the existing debug identifier; copy when intact.
			cv_size, cv_rva = struct.unpack_from('<II', record.raw, 76)
			if cv_size:
				cv_data = self._read_at(cv_rva, cv_size)
				if cv_data is not None:
					record.cv_blob = _Blob(cv_data)
			misc_size, misc_rva = struct.unpack_from('<II', record.raw, 84)
			if misc_size:
				misc_data = self._read_at(misc_rva, misc_size)
				if misc_data is not None:
					record.misc_blob = _Blob(misc_data)
			modules.append(record)
		self._modules = modules
		return modules

	def parse_exception(self):
		"""Read the exception stream's primary record."""
		self._exception = None
		entries = self._streams_of_type(_EXCEPTION_STREAM)
		if not entries:
			return None
		raw = self._require_stream(entries[0], 'ExceptionStream')
		if len(raw) < _EXCEPTION_STREAM_SIZE:
			raise MinidumpStructureError(
				'ExceptionStream is truncated: %d bytes, need %d'
				% (len(raw), _EXCEPTION_STREAM_SIZE)
			)
		record = _ExceptionRecord()
		record.thread_id = _u32(raw, 0)
		# ThreadId(4) Alignment(4) ExceptionRecord(152) ThreadContext(8).
		record.raw = raw[4:_EXCEPTION_STREAM_SIZE]
		record.context_size, record.context_rva = struct.unpack_from('<II', raw, _EXCEPTION_STREAM_SIZE - 8)
		self._exception = record
		return record

	# ------------------------------------------------------------------
	# global memory table
	# ------------------------------------------------------------------
	def parse_memory(self):
		"""Read every global memory range descriptor of the source dump.

		Memory64ListStream stores payloads contiguously starting at BaseRva and
		is the preferred view; MemoryListStream stores a per-descriptor RVA.
		Both kinds are recorded so that duplicated copies can be cross-checked
		instead of silently ignored.
		"""
		sources = []

		for entry in self._streams_of_type(_MEMORY64_LIST_STREAM):
			raw = self._require_stream(entry, 'Memory64ListStream')
			if len(raw) < 16:
				raise MinidumpStructureError('Memory64ListStream is truncated: missing header')
			count, base_rva = struct.unpack_from('<QQ', raw, 0)
			available = (len(raw) - 16) // _MEMORY64_DESCRIPTOR_SIZE
			if count > available:
				raise MinidumpStructureError(
					'Memory64ListStream is truncated: declares %d ranges, stream only holds %d '
					'descriptors' % (count, available)
				)
			payload_rva = base_rva
			for index in range(count):
				start, size = struct.unpack_from('<QQ', raw, 16 + index * _MEMORY64_DESCRIPTOR_SIZE)
				if size:
					sources.append(_Source(
						start, start + size, payload_rva, 'Memory64ListStream range %d' % (index,)))
				payload_rva += size

		for entry in self._streams_of_type(_MEMORY_LIST_STREAM):
			raw = self._require_stream(entry, 'MemoryListStream')
			if len(raw) < 4:
				raise MinidumpStructureError('MemoryListStream is truncated: missing header')
			count = _u32(raw, 0)
			available = (len(raw) - 4) // _MEMORY_DESCRIPTOR_SIZE
			if count > available:
				raise MinidumpStructureError(
					'MemoryListStream is truncated: declares %d ranges, stream only holds %d '
					'descriptors' % (count, available)
				)
			for index in range(count):
				offset = 4 + index * _MEMORY_DESCRIPTOR_SIZE
				start, size, rva = struct.unpack_from('<QII', raw, offset)
				if size:
					sources.append(_Source(
						start, start + size, rva, 'MemoryListStream range %d' % (index,)))

		self._memory_sources = sources
		return sources

	# ------------------------------------------------------------------
	# payload resolvers
	# ------------------------------------------------------------------
	def _resolve_thread_context(self, thread):
		if thread.context_size == 0:
			raise MinidumpStructureError(
				'missing thread context for %s: empty ThreadContext location descriptor'
				% (thread.label(),)
			)
		raw = self._read_at(thread.context_rva, thread.context_size)
		if raw is None:
			raise MinidumpStructureError(
				'truncated thread context for %s: bytes [0x%x, 0x%x) extend past end of file (0x%x)'
				% (thread.label(), thread.context_rva, thread.context_rva + thread.context_size,
				   self.file_size)
			)
		return raw

	def _resolve_exception_context(self, exception):
		what = 'exception context for thread %d (0x%x)' % (exception.thread_id, exception.thread_id)
		if exception.context_size == 0:
			raise MinidumpStructureError(
				'missing %s: empty ThreadContext location descriptor' % (what,)
			)
		raw = self._read_at(exception.context_rva, exception.context_size)
		if raw is None:
			raise MinidumpStructureError(
				'%s is truncated: bytes [0x%x, 0x%x) extend past end of file (0x%x)'
				% (what, exception.context_rva, exception.context_rva + exception.context_size,
				   self.file_size)
			)
		return raw

	def _stack_payload(self, thread):
		"""Return the thread's complete stack payload, or None if truncated.

		A payload that extends past the end of the file is rejected as a whole:
		its readable prefix is not used as evidence.
		"""
		if thread.stack_size == 0:
			return None
		return self._read_at(thread.stack_rva, thread.stack_size)

	# ------------------------------------------------------------------
	# request normalisation
	# ------------------------------------------------------------------
	@staticmethod
	def normalize_thread_ids(thread_ids):
		if thread_ids is None:
			return []
		if isinstance(thread_ids, (int, str)):
			thread_ids = [thread_ids]
		result = []
		for value in thread_ids:
			value = _parse_int(value, 'thread id')
			if value < 0:
				raise MinidumpExportError('thread id must not be negative: %d' % (value,))
			if value not in result:
				result.append(value)
		return result

	@staticmethod
	def normalize_ranges(extra_ranges):
		"""Accept (start, end) pairs, [start, end] pairs and "start-end" strings."""
		if extra_ranges is None:
			return []
		if (isinstance(extra_ranges, (tuple, list)) and len(extra_ranges) == 2
				and not isinstance(extra_ranges[0], (tuple, list, str))):
			extra_ranges = [extra_ranges]
		result = []
		for item in extra_ranges:
			if isinstance(item, str):
				parts = item.replace(':', '-').split('-')
				if len(parts) != 2:
					raise MinidumpExportError(
						'extra range %r is not a "start-end" half-open interval' % (item,)
					)
				start, end = _parse_int(parts[0], 'range start'), _parse_int(parts[1], 'range end')
			else:
				try:
					start, end = item
				except (TypeError, ValueError):
					raise MinidumpExportError(
						'extra range %r is not a (start, end) half-open interval' % (item,)
					)
				start = _parse_int(start, 'range start')
				end = _parse_int(end, 'range end')
			if start < 0 or end < 0:
				raise MinidumpExportError('extra range values must not be negative: %r' % (item,))
			if end <= start:
				raise MinidumpExportError(
					'extra range %r is empty: half-open intervals need start < end' % (item,)
				)
			result.append((start, end))
		return result

	# ------------------------------------------------------------------
	# memory resolution
	# ------------------------------------------------------------------
	@staticmethod
	def _merge_requirements(requirements):
		"""Return the union of half-open (start, end, label) requirements."""
		sorted_requirements = sorted(requirements, key=lambda item: (item[0], item[1]))
		merged = []
		for start, end, label in sorted_requirements:
			if merged and start <= merged[-1].end:
				if end > merged[-1].end:
					merged[-1].end = end
			else:
				merged.append(_MergedRange(start, end))
		return merged

	def _providers(self, threads):
		"""Complete payload sources usable as evidence, direct stacks first."""
		providers = []
		for thread in threads:
			payload = self._stack_payload(thread)
			if payload is None:
				continue
			providers.append(_Source(
				thread.stack_start,
				thread.stack_start + thread.stack_size,
				thread.stack_rva,
				'stack payload of %s' % (thread.label(),),
			))
		for source in self._memory_sources:
			# A descriptor alone is not evidence; the payload must be complete.
			if self._read_at(source.file_rva, source.end - source.start) is None:
				continue
			providers.append(source)
		return providers

	def _resolve_memory(self, threads, extra_ranges):
		"""Merge requested windows and fill every byte from complete sources.

		Returns sorted, non-overlapping ``_MergedRange`` objects whose ``data``
		is the exact original content of the covered virtual addresses.
		"""
		requirements = []
		for thread in threads:
			if thread.stack_size:
				requirements.append((
					thread.stack_start,
					thread.stack_start + thread.stack_size,
					'stack of %s' % (thread.label(),),
				))
		for start, end in extra_ranges:
			requirements.append((start, end, 'requested range [0x%x, 0x%x)' % (start, end)))
		if not requirements:
			return []

		merged_ranges = self._merge_requirements(requirements)
		providers = self._providers(threads)

		for merged_range in merged_ranges:
			size = merged_range.size
			buffer = bytearray(size)
			filled = bytearray(size)
			for provider, overlap_start, overlap_end in self._iter_overlaps(providers, merged_range):
				payload = self._read_at(
					provider.file_rva + (overlap_start - provider.start),
					overlap_end - overlap_start,
				)
				if payload is None:
					continue
				base = overlap_start - merged_range.start
				for index in range(overlap_end - overlap_start):
					position = base + index
					if filled[position] and buffer[position] != payload[index]:
						raise MinidumpConflictError(
							'conflicting bytes at virtual address 0x%x: %s and %s disagree'
							% (overlap_start + index,
							   self._owner_of(providers, overlap_start + index, provider),
							   provider.label)
						)
					buffer[position] = payload[index]
					filled[position] = 1
			if 0 in filled:
				missing_offset = filled.index(0)
				address = merged_range.start + missing_offset
				raise MinidumpMissingMemoryError(
					'no complete source for virtual address 0x%x (%s): neither the global '
					'memory table nor the direct stack payloads provide these bytes'
					% (address, self._requirement_label(requirements, address))
				)
			merged_range.data = buffer
		return merged_ranges

	@staticmethod
	def _iter_overlaps(providers, merged_range):
		for provider in providers:
			if provider.end <= merged_range.start or provider.start >= merged_range.end:
				continue
			yield (provider,
				   max(merged_range.start, provider.start),
				   min(merged_range.end, provider.end))

	@staticmethod
	def _owner_of(providers, address, current):
		for provider in providers:
			if provider is not current and provider.start <= address < provider.end:
				return provider.label
		return 'earlier source'

	@staticmethod
	def _requirement_label(requirements, address):
		for start, end, label in requirements:
			if start <= address < end:
				return label
		return 'requested address'

	# ------------------------------------------------------------------
	# output construction
	# ------------------------------------------------------------------
	def _collect_output(self, threads, merged_ranges):
		"""Gather every blob the output needs and return a layout description."""
		contexts = [self._resolve_thread_context(thread) for thread in threads]

		exception = self._exception
		exception_context = None
		if exception is not None and exception.thread_id in [t.thread_id for t in threads]:
			exception_context = self._resolve_exception_context(exception)

		for module in self._modules:
			if module.name_blob is None:
				raise MinidumpStructureError(
					'module descriptor at base 0x%x has no readable ModuleName string'
					% (_u64(module.raw, 0),)
				)
			cv_size = _u32(module.raw, 76)
			if cv_size and module.cv_blob is None:
				raise MinidumpStructureError(
					'debug identifier (CvRecord) of module at base 0x%x is truncated: '
					'bytes [0x%x, 0x%x) extend past end of file (0x%x)'
					% (_u64(module.raw, 0), _u32(module.raw, 80),
					   _u32(module.raw, 80) + cv_size, self.file_size)
				)

		return {
			'threads': threads,
			'contexts': contexts,
			'exception': exception if exception_context is not None else None,
			'exception_context': exception_context,
			'modules': self._modules,
			'merged_ranges': merged_ranges,
		}

	@staticmethod
	def _assign_blob_offsets(blobs, start):
		offset = start
		for blob in blobs:
			offset = _align(offset)
			blob.offset = offset
			offset += len(blob.data)
		return offset

	@staticmethod
	def _align_blob_start(offset):
		return _align(offset)

	def _build_streams(self, output):
		"""Return the final stream buffers for a laid out output."""
		threads = output['threads']
		contexts = output['contexts']
		exception = output['exception']
		exception_context = output['exception_context']
		modules = output['modules']
		merged_ranges = output['merged_ranges']

		streams = []

		sysinfo = bytearray(self._system_info_raw)
		if self._csd_blob is not None:
			struct.pack_into('<I', sysinfo, _SYSTEM_INFO_CSD_RVA_OFFSET, self._csd_blob.offset)
		streams.append((_SYSTEM_INFO_STREAM, sysinfo))

		if modules:
			module_table = bytearray(struct.pack('<I', len(modules)))
			for module in modules:
				entry = bytearray(module.raw)
				struct.pack_into('<I', entry, 20, module.name_blob.offset)
				if module.cv_blob is not None:
					struct.pack_into('<I', entry, 80, module.cv_blob.offset)
				else:
					# Keep the descriptor but make it point at nothing: no
					# readable debug identifier existed in the source.
					struct.pack_into('<II', entry, 76, 0, 0)
				if module.misc_blob is not None:
					struct.pack_into('<I', entry, 88, module.misc_blob.offset)
				else:
					struct.pack_into('<II', entry, 84, 0, 0)
				module_table += entry
			streams.append((_MODULE_LIST_STREAM, module_table))

		thread_table = bytearray(struct.pack('<I', len(threads)))
		for thread, context in zip(threads, contexts):
			merged = self._find_merged_range(merged_ranges, thread.stack_start)
			stack_rva = 0
			stack_start = 0
			stack_size = 0
			if thread.stack_size:
				stack_rva = merged.data_offset + (thread.stack_start - merged.start)
				stack_start = thread.stack_start
				stack_size = thread.stack_size
			thread_table += struct.pack(
				'<IIIIQQIIII',
				thread.thread_id, thread.suspend_count, thread.priority_class, thread.priority,
				thread.teb, stack_start, stack_size, stack_rva,
				len(context), 0,
			)
			# Patch the context RVA, which lives at offset 40 within the record.
			struct.pack_into('<I', thread_table, len(thread_table) - 4,
							 self._context_offsets[thread.thread_id])
		streams.append((_THREAD_LIST_STREAM, thread_table))

		if exception is not None:
			record = bytearray(exception.raw)
			struct.pack_into('<I', record, len(record) - 4, exception_context.offset)
			streams.append((_EXCEPTION_STREAM, record))

		memory_table = bytearray(struct.pack('<QQ', len(merged_ranges), output['base_rva']))
		for merged_range in merged_ranges:
			memory_table += struct.pack('<QQ', merged_range.start, merged_range.size)
		streams.append((_MEMORY64_LIST_STREAM, memory_table))

		return streams

	@staticmethod
	def _find_merged_range(merged_ranges, address):
		for merged_range in merged_ranges:
			if merged_range.start <= address < merged_range.end:
				return merged_range
		raise MinidumpExportError('internal error: address 0x%x was not laid out' % (address,))

	def _write_output(self, output_path, output):
		"""Write the complete file through a temporary file, atomically."""
		streams = output['streams']
		blobs = output['blobs']
		merged_ranges = output['merged_ranges']
		table_offsets = output['table_offsets']
		payload_offset = output['base_rva']

		directory_rva = _HEADER_SIZE
		directory_size = len(streams) * _DIRECTORY_ENTRY_SIZE
		data_end = self._layout_end(output)
		header_flags = self.header['flags']

		directory = bytearray()
		for (stream_type, table), table_offset in zip(streams, table_offsets):
			directory += struct.pack('<III', stream_type, len(table), table_offset)

		header = struct.pack(
			'<IIIIIQ',
			self.header['version'],
			len(streams),
			directory_rva,
			self.header['checksum'],
			self.header['timestamp'],
			header_flags,
		)

		target_dir = os.path.dirname(os.path.abspath(output_path))
		os.makedirs(target_dir, exist_ok=True) if target_dir else None
		fd, temporary_path = tempfile.mkstemp(prefix='.minidump-export-', dir=target_dir)
		try:
			with os.fdopen(fd, 'wb') as out:
				out.write(b'MDMP')
				out.write(header)
				out.write(directory)
				position = directory_rva + directory_size
				for (stream_type, table), table_offset in zip(streams, table_offsets):
					position = self._pad_to(out, position, table_offset)
					out.write(table)
					position += len(table)
				position = data_end
				for blob in blobs:
					position = self._pad_to(out, position, blob.offset)
					out.write(blob.data)
					position += len(blob.data)
				position = self._pad_to(out, position, payload_offset)
				for merged_range in merged_ranges:
					out.write(merged_range.data)
					position += merged_range.size
				out.flush()
				os.fsync(out.fileno())
			os.replace(temporary_path, output_path)
		except BaseException:
			try:
				os.unlink(temporary_path)
			except OSError:
				pass
			raise

	@staticmethod
	def _pad_to(out, position, target):
		if target < position:
			raise MinidumpExportError(
				'internal error: output layout overlaps at 0x%x (current 0x%x)' % (target, position))
		if target > position:
			out.write(b'\x00' * (target - position))
		return target

	@staticmethod
	def _layout_end(output):
		end = 0
		for blob in output['blobs']:
			end = max(end, blob.offset + len(blob.data))
		for merged_range in output['merged_ranges']:
			end = max(end, merged_range.data_offset + merged_range.size)
		return end
