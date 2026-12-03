const BOM_FORMATS: Record<string, string> = { cyclonedx: 'CycloneDX', spdx: 'SPDX' };

/** A media type another TEA server published, as a short label that fits the format column. */
export function mediaTypeLabel(mediaType: string): string {
    const subtype = (mediaType.split(';')[0].split('/')[1] || mediaType).trim().replace(/^vnd\./, '');
    const [name, suffix] = subtype.split('+');
    const label = BOM_FORMATS[name.toLowerCase()] ?? name.toUpperCase();
    return suffix ? `${label} ${suffix.toUpperCase()}` : label;
}
