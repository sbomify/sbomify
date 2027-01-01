// The server passes its configured ceiling; this is only the fallback.
export const DEFAULT_MAX_UPLOAD_SIZE_MB = 100;
export const ALLOWED_MIME_TYPES = ['application/json', 'text/xml', 'application/xml'];
export const ALLOWED_EXTENSIONS = ['.json', '.spdx', '.cdx', '.xml'];

import type { UploadBomType } from '../../core/js/components/upload-dialog'

export type { UploadBomType }

export function bomTypeLabel(bomType: UploadBomType): string {
    if (bomType === 'vex') return 'VEX'
    if (bomType === 'cbom') return 'CBOM'
    return 'SBOM'
}

export function buildUploadEndpoint(componentId: string, bomType: UploadBomType, review: boolean = false): string {
    // The default SBOM case must omit bom_type: the server's CBOM
    // auto-detection only runs when the caller leaves it unset.
    const base = `/api/v1/sboms/upload-file/${componentId}`
    if (bomType === 'sbom') return base
    // Only a VEX can wait for approval: it is the one artifact that changes
    // which findings everyone sees as open.
    const query = `bom_type=${encodeURIComponent(bomType)}${bomType === 'vex' && review ? '&review=true' : ''}`
    return `${base}?${query}`
}

export function validateUploadFile(file: File, bomType: UploadBomType, maxSizeMb: number = DEFAULT_MAX_UPLOAD_SIZE_MB): string | null {
    if (file.size > maxSizeMb * 1024 * 1024) {
        return `File size must be ${maxSizeMb}MB or smaller`
    }

    const dotIndex = file.name.lastIndexOf('.')
    const fileExtension = dotIndex >= 0 ? file.name.toLowerCase().slice(dotIndex) : '';
    const hasValidType = ALLOWED_MIME_TYPES.includes(file.type);
    const hasValidExtension = ALLOWED_EXTENSIONS.includes(fileExtension);

    if (!hasValidType && !hasValidExtension) {
        const allowed = bomType === 'vex' ? '.json, .cdx, .xml' : bomType === 'cbom' ? '.json, .cdx' : '.json, .spdx, .cdx'
        return `Please select a valid ${bomTypeLabel(bomType)} file (${allowed})`
    }

    // XML is only meaningful for CycloneDX VEX; SBOM and CBOM uploads are
    // JSON formats. Catch by extension AND by MIME (a .cdx file the browser
    // tags as XML).
    const isXml = fileExtension === '.xml' || file.type === 'application/xml' || file.type === 'text/xml'
    if (bomType !== 'vex' && isXml) {
        return `XML uploads are supported for VEX only; a ${bomTypeLabel(bomType)} must be JSON`
    }

    // Catch both bare ".spdx" and the common ".spdx.json" naming. The server
    // inspects the content either way; this just fails obvious cases early.
    if (bomType === 'vex' && /\.spdx(\.|$)/.test(file.name.toLowerCase())) {
        return 'SPDX files are SBOM-only; a VEX must be CycloneDX, OpenVEX, or CSAF (.json, .cdx, .xml)'
    }
    if (bomType === 'cbom' && /\.spdx(\.|$)/.test(file.name.toLowerCase())) {
        return 'A CBOM must be a CycloneDX JSON document (.json, .cdx)'
    }

    return null
}

export function buildPreviewEndpoint(componentId: string): string {
    return `/api/v1/vulnerability-scanning/components/${componentId}/vex-preview`
}
