# @convertfly/sdk

Official JavaScript/TypeScript SDK for the [ConvertFly](https://convertfly.io) file conversion API. Zero dependencies, native `fetch`, Node.js 18+.

```bash
npm install @convertfly/sdk
```

```js
import { ConvertFly } from '@convertfly/sdk'

const client = new ConvertFly({ apiKey: process.env.CONVERTFLY_API_KEY })
```

Get an API key from your [ConvertFly dashboard](https://convertfly.io/dashboard). Every account converts 10 files a day for free, through the API as on the website; beyond that, conversions use credits. Rate limit: 100 requests per hour per key. Every response exposes your remaining credits in the `X-Credits-Remaining` header.

## Example 1: convert a local file in one call

```js
const { url } = await client.convert('./report.md', { to: 'pdf' })
console.log('Download link (valid for 1 hour):', url)

// With options and a Buffer:
const result = await client.convert(imageBuffer, {
  to: 'webp',
  filename: 'photo.png',
  options: { quality: 80 },
})
```

`convert()` creates an `import/upload + convert + export/url` job, uploads your file to the presigned URL, waits for completion and returns the output URL.

For a file that is already online, `convertUrl()` skips the upload: ConvertFly fetches it.

```js
const { url } = await client.convertUrl('https://example.com/photo.png', { to: 'pdf' })
```

## Example 2: build a job task by task

```js
const job = await client.jobs.create({
  tasks: {
    'import-1': { operation: 'import/url', url: 'https://example.com/photo.png' },
    'convert-1': { operation: 'convert', input: 'import-1', output_format: 'pdf' },
    'export-1': { operation: 'export/url', input: 'convert-1' },
  },
  tag: 'my-batch',
})

const finished = await client.jobs.wait(job.id, { timeout: 120_000 })
const file = finished.tasks.find(t => t.operation === 'export/url').result.files[0]
console.log(file.url)

// Also available: client.jobs.get(id), client.jobs.list({ tag }),
// client.tasks.get(id), client.tasks.cancel(id), client.tasks.retry(id)
```

## Example 3: verify a webhook delivery

```js
import { verifyWebhook } from '@convertfly/sdk'

app.post('/webhooks/convertfly', express.raw({ type: 'application/json' }), (req, res) => {
  const ok = verifyWebhook(
    req.body,                                  // raw body, before JSON parsing
    req.get('X-ConvertFly-Signature'),         // "v1=<hex>"
    req.get('X-ConvertFly-Timestamp'),         // Unix seconds
    process.env.CONVERTFLY_WEBHOOK_SECRET      // "whsec_..."
  )
  if (!ok) return res.status(401).end()

  const event = JSON.parse(req.body)
  console.log(event.event, event.data)
  res.status(200).end()
})
```

Signatures are HMAC-SHA256 over `` `${timestamp}.${body}` ``; deliveries older than 5 minutes are rejected by default.

## Errors

All API errors throw `ConvertFlyError` with `status`, `code` and `body` properties.

## License

MIT
