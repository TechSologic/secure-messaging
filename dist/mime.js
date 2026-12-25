const EXTENSION_TO_MIME = {
    txt: 'text/plain',
    text: 'text/plain',
    log: 'text/plain',
    md: 'text/markdown',
    markdown: 'text/markdown',
    json: 'application/json',
    csv: 'text/csv',
    xml: 'application/xml',
    yaml: 'text/yaml',
    yml: 'text/yaml',
    pdf: 'application/pdf',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    webp: 'image/webp',
    svg: 'image/svg+xml',
    bmp: 'image/bmp',
    tif: 'image/tiff',
    tiff: 'image/tiff',
    heic: 'image/heic',
    heif: 'image/heif',
    mp3: 'audio/mpeg',
    wav: 'audio/wav',
    ogg: 'audio/ogg',
    flac: 'audio/flac',
    m4a: 'audio/mp4',
    mp4: 'video/mp4',
    m4v: 'video/mp4',
    mov: 'video/quicktime',
    webm: 'video/webm',
    mkv: 'video/x-matroska',
    avi: 'video/x-msvideo',
    zip: 'application/zip',
    gz: 'application/gzip',
    gzip: 'application/gzip',
    tar: 'application/x-tar',
    tgz: 'application/gzip',
    '7z': 'application/x-7z-compressed',
    rar: 'application/vnd.rar',
    doc: 'application/msword',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    xls: 'application/vnd.ms-excel',
    xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    ppt: 'application/vnd.ms-powerpoint',
    pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
};
export const inferMimeTypeFromFilename = (filename) => {
    if (!filename)
        return null;
    const trimmed = filename.trim();
    if (!trimmed)
        return null;
    const lower = trimmed.toLowerCase();
    if (lower.endsWith('.tar.gz'))
        return 'application/gzip';
    if (lower.endsWith('.tar.bz2'))
        return 'application/x-bzip2';
    const lastDot = trimmed.lastIndexOf('.');
    if (lastDot <= 0 || lastDot === trimmed.length - 1)
        return null;
    const ext = trimmed.slice(lastDot + 1).toLowerCase();
    return EXTENSION_TO_MIME[ext] || null;
};
export const resolveMimeType = (provided, filename, fallback = 'application/octet-stream') => {
    if (provided && provided.trim())
        return provided;
    const inferred = inferMimeTypeFromFilename(filename);
    return inferred ?? fallback;
};
