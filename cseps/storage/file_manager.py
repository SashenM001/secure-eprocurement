"""
CSePS File Manager

Atomic file I/O operations with write-temp-rename pattern.
Handles JSON, CSV, and PEM file operations safely.
"""

import os
import json
import tempfile
import shutil
from pathlib import Path
from typing import Any, Dict, List

from utils.exceptions import FileNotFoundError, FilePermissionError, FileWriteError, CorruptedDataError
from utils.json_encoder import to_json, from_json


class FileManager:
    """Handles all file I/O operations with atomic writes."""

    @staticmethod
    def ensure_directory(directory: str) -> None:
        """
        Ensure directory exists, create if necessary.

        Args:
            directory: Directory path

        Raises:
            FilePermissionError: If directory cannot be created
        """
        try:
            Path(directory).mkdir(parents=True, exist_ok=True)
        except PermissionError as e:
            raise FilePermissionError(f"Permission denied creating directory {directory}: {str(e)}")
        except Exception as e:
            raise FilePermissionError(f"Failed to create directory {directory}: {str(e)}")

    @staticmethod
    def write_json(filepath: str, data: Any, indent: int = 2) -> None:
        """
        Write data to JSON file atomically.

        Uses write-temp-rename pattern to prevent partial writes.

        Args:
            filepath: Target file path
            data: Python object to serialize
            indent: JSON indentation

        Raises:
            FilePermissionError: If file cannot be written
            FileWriteError: If write operation fails
        """
        try:
            # Ensure directory exists
            directory = os.path.dirname(filepath)
            if directory:
                FileManager.ensure_directory(directory)

            # Write to temporary file
            temp_fd, temp_path = tempfile.mkstemp(dir=directory if directory else None)
            try:
                with os.fdopen(temp_fd, 'w') as f:
                    json_content = to_json(data, indent=indent)
                    f.write(json_content)

                # Atomic rename
                shutil.move(temp_path, filepath)
            except Exception as e:
                # Clean up temp file
                if os.path.exists(temp_path):
                    os.remove(temp_path)
                raise e
        except FilePermissionError:
            raise
        except Exception as e:
            raise FileWriteError(f"Failed to write JSON to {filepath}: {str(e)}")

    @staticmethod
    def read_json(filepath: str) -> Any:
        """
        Read and parse JSON file.

        Args:
            filepath: File path to read

        Returns:
            Deserialized Python object

        Raises:
            FileNotFoundError: If file doesn't exist
            CorruptedDataError: If JSON is malformed
        """
        try:
            if not os.path.exists(filepath):
                raise FileNotFoundError(f"File not found: {filepath}")

            with open(filepath, 'r') as f:
                content = f.read()
                return from_json(content)
        except FileNotFoundError:
            raise
        except json.JSONDecodeError as e:
            raise CorruptedDataError(f"JSON parse error in {filepath}: {str(e)}")
        except Exception as e:
            raise FileNotFoundError(f"Error reading {filepath}: {str(e)}")

    @staticmethod
    def write_text(filepath: str, content: str) -> None:
        """
        Write text to file atomically.

        Args:
            filepath: Target file path
            content: Text content

        Raises:
            FileWriteError: If write fails
        """
        try:
            directory = os.path.dirname(filepath)
            if directory:
                FileManager.ensure_directory(directory)

            temp_fd, temp_path = tempfile.mkstemp(dir=directory if directory else None)
            try:
                with os.fdopen(temp_fd, 'w') as f:
                    f.write(content)
                shutil.move(temp_path, filepath)
            except Exception as e:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
                raise e
        except Exception as e:
            raise FileWriteError(f"Failed to write text to {filepath}: {str(e)}")

    @staticmethod
    def read_text(filepath: str) -> str:
        """
        Read text file.

        Args:
            filepath: File path to read

        Returns:
            File content as string

        Raises:
            FileNotFoundError: If file doesn't exist
        """
        try:
            if not os.path.exists(filepath):
                raise FileNotFoundError(f"File not found: {filepath}")

            with open(filepath, 'r') as f:
                return f.read()
        except FileNotFoundError:
            raise
        except Exception as e:
            raise FileNotFoundError(f"Error reading {filepath}: {str(e)}")

    @staticmethod
    def write_binary(filepath: str, data: bytes) -> None:
        """
        Write binary data to file atomically.

        Args:
            filepath: Target file path
            data: Binary data

        Raises:
            FileWriteError: If write fails
        """
        try:
            directory = os.path.dirname(filepath)
            if directory:
                FileManager.ensure_directory(directory)

            temp_fd, temp_path = tempfile.mkstemp(dir=directory if directory else None)
            try:
                with os.fdopen(temp_fd, 'wb') as f:
                    f.write(data)
                shutil.move(temp_path, filepath)
            except Exception as e:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
                raise e
        except Exception as e:
            raise FileWriteError(f"Failed to write binary to {filepath}: {str(e)}")

    @staticmethod
    def read_binary(filepath: str) -> bytes:
        """
        Read binary file.

        Args:
            filepath: File path to read

        Returns:
            File content as bytes

        Raises:
            FileNotFoundError: If file doesn't exist
        """
        try:
            if not os.path.exists(filepath):
                raise FileNotFoundError(f"File not found: {filepath}")

            with open(filepath, 'rb') as f:
                return f.read()
        except FileNotFoundError:
            raise
        except Exception as e:
            raise FileNotFoundError(f"Error reading {filepath}: {str(e)}")

    @staticmethod
    def append_json_array(filepath: str, item: Any) -> None:
        """
        Append item to JSON array file (for ledger).

        Ensures atomic append with write-temp-rename.

        Args:
            filepath: File path (must contain JSON array)
            item: Item to append

        Raises:
            CorruptedDataError: If existing file is not valid JSON array
            FileWriteError: If append fails
        """
        try:
            directory = os.path.dirname(filepath)
            if directory:
                FileManager.ensure_directory(directory)

            # Load existing array
            if os.path.exists(filepath):
                data = FileManager.read_json(filepath)
                if not isinstance(data, list):
                    raise CorruptedDataError(f"{filepath} is not a JSON array")
            else:
                data = []

            # Append item
            data.append(item)

            # Write atomically
            FileManager.write_json(filepath, data)
        except (CorruptedDataError, FileWriteError):
            raise
        except Exception as e:
            raise FileWriteError(f"Failed to append to {filepath}: {str(e)}")

    @staticmethod
    def file_exists(filepath: str) -> bool:
        """Check if file exists."""
        return os.path.exists(filepath)

    @staticmethod
    def delete_file(filepath: str) -> None:
        """
        Delete file.

        Args:
            filepath: File path to delete

        Raises:
            FilePermissionError: If file cannot be deleted
        """
        try:
            if os.path.exists(filepath):
                os.remove(filepath)
        except PermissionError as e:
            raise FilePermissionError(f"Permission denied deleting {filepath}: {str(e)}")
        except Exception as e:
            raise FilePermissionError(f"Failed to delete {filepath}: {str(e)}")

    @staticmethod
    def list_files(directory: str, pattern: str = None) -> List[str]:
        """
        List files in directory.

        Args:
            directory: Directory path
            pattern: Optional glob pattern (e.g., '*.json')

        Returns:
            List of file paths
        """
        if not os.path.isdir(directory):
            return []

        if pattern:
            import glob
            return glob.glob(os.path.join(directory, pattern))
        else:
            return [os.path.join(directory, f) for f in os.listdir(directory)
                    if os.path.isfile(os.path.join(directory, f))]

    @staticmethod
    def get_file_size(filepath: str) -> int:
        """Get file size in bytes."""
        if not os.path.exists(filepath):
            return 0
        return os.path.getsize(filepath)

    @staticmethod
    def write_csv(filepath: str, headers: List[str], rows: List[List[Any]]) -> None:
        """
        Write CSV file.

        Args:
            filepath: Target file path
            headers: Column headers
            rows: List of row data (lists or dicts)

        Raises:
            FileWriteError: If write fails
        """
        try:
            import csv

            directory = os.path.dirname(filepath)
            if directory:
                FileManager.ensure_directory(directory)

            temp_fd, temp_path = tempfile.mkstemp(dir=directory if directory else None, suffix='.csv')
            try:
                with os.fdopen(temp_fd, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(headers)
                    writer.writerows(rows)
                shutil.move(temp_path, filepath)
            except Exception as e:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
                raise e
        except Exception as e:
            raise FileWriteError(f"Failed to write CSV to {filepath}: {str(e)}")

    @staticmethod
    def read_csv(filepath: str) -> tuple:
        """
        Read CSV file.

        Args:
            filepath: File path to read

        Returns:
            Tuple of (headers, rows)

        Raises:
            FileNotFoundError: If file doesn't exist
        """
        try:
            import csv

            if not os.path.exists(filepath):
                raise FileNotFoundError(f"File not found: {filepath}")

            with open(filepath, 'r', newline='') as f:
                reader = csv.reader(f)
                headers = next(reader)
                rows = list(reader)
                return headers, rows
        except FileNotFoundError:
            raise
        except Exception as e:
            raise FileNotFoundError(f"Error reading CSV {filepath}: {str(e)}")
