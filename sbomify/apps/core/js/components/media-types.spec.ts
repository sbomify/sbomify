import { describe, expect, test } from 'bun:test';

import { mediaTypeLabel } from './media-types';

describe('mediaTypeLabel', () => {
    test('names the BOM formats the way SBOM rows do', () => {
        expect(mediaTypeLabel('application/vnd.cyclonedx+json')).toBe('CycloneDX JSON');
        expect(mediaTypeLabel('application/spdx+json; version=2.3')).toBe('SPDX JSON');
    });

    test('keeps the subtype of anything else, short enough for the format column', () => {
        expect(mediaTypeLabel('application/pdf')).toBe('PDF');
        expect(mediaTypeLabel('text/plain')).toBe('PLAIN');
        expect(mediaTypeLabel('')).toBe('');
    });
});
