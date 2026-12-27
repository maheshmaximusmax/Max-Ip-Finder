package com.maxengineering.maxipfinder

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException

/** Lightweight dependency-free ContentProvider for sharing exported CSV/JSON files safely. */
class ExportFileProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    private fun resolveSafeFile(uri: Uri): File {
        val ctx = context ?: throw FileNotFoundException("Context unavailable")
        val exportRoot = File(ctx.cacheDir, "exports").canonicalFile
        val name = uri.lastPathSegment ?: throw FileNotFoundException("Missing file name")
        val target = File(exportRoot, name).canonicalFile
        if (target.parentFile != exportRoot || !target.isFile) {
            throw FileNotFoundException("File not found")
        }
        return target
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        return ParcelFileDescriptor.open(resolveSafeFile(uri), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val file = resolveSafeFile(uri)
        val cols = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val row = arrayOfNulls<Any>(cols.size)
        for (i in cols.indices) {
            row[i] = when (cols[i]) {
                OpenableColumns.DISPLAY_NAME -> file.name
                OpenableColumns.SIZE -> file.length()
                else -> null
            }
        }
        return MatrixCursor(cols, 1).apply { addRow(row) }
    }

    override fun getType(uri: Uri): String {
        val name = uri.lastPathSegment?.lowercase() ?: ""
        return when {
            name.endsWith(".csv") -> "text/csv"
            name.endsWith(".json") -> "application/json"
            else -> "application/octet-stream"
        }
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0
}
