import DOMPurify from 'isomorphic-dompurify'
export function Note({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
}
