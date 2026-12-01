/**
 * Browser download helper.
 *
 * The anchor has to be in the document for older WebKit builds, and the object
 * URL has to outlive the click task: Firefox and Safari cancel the download if
 * the URL is revoked before the navigation is committed.
 */
export function downloadTextFile(name: string, contents: string, mimeType: string) {
  const blob = new Blob([contents], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  anchor.rel = 'noopener';
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function downloadJsonFile(name: string, value: unknown) {
  downloadTextFile(name, JSON.stringify(value, null, 2), 'application/json');
}
