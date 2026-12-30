import DOMPurify from 'dompurify'

// 邮件正文是不可信输入：剥掉 <style> 里的 @import 外链 CSS，
// 以及 style 属性中的 expression()/javascript:（旧 IE 向量，纵深防御）。
DOMPurify.addHook('afterSanitizeElements', (node) => {
    if (node.tagName !== 'STYLE') return
    node.textContent = (node.textContent || '')
        .replace(/@import\b[^;]*(?:;|$)/gi, '')
        .replace(/expression\s*\(/gi, '')
        .replace(/javascript\s*:/gi, '')
})

DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    const style = node.getAttribute?.('style')
    if (style && /(?:expression\s*\(|javascript\s*:)/i.test(style)) {
        node.setAttribute('style', style
            .replace(/expression\s*\([^)]*\)/gi, '')
            .replace(/javascript\s*:/gi, ''))
    }
    if (node.tagName !== 'A' || node.getAttribute('target')?.toLowerCase() !== '_blank') return
    const rel = new Set((node.getAttribute('rel') || '').split(/\s+/).filter(Boolean))
    rel.add('noopener')
    rel.add('noreferrer')
    node.setAttribute('rel', [...rel].join(' '))
})

export function sanitizeEmailHtml(html, { returnDom = false, wholeDocument = true } = {}) {
    return DOMPurify.sanitize(html || '', {
        RETURN_DOM: returnDom,
        WHOLE_DOCUMENT: wholeDocument,
        ADD_ATTR: ['target'],
        // 禁表单（钓鱼登录表单）和自动播放媒体，邮件正文不需要这些。
        FORBID_TAGS: ['form', 'input', 'button', 'select', 'textarea', 'option',
            'video', 'audio', 'source', 'track',
            'link', 'meta', 'base', 'frame', 'frameset'],
        FORBID_ATTR: ['formaction', 'ping'],
    })
}

export function escapeEmailText(value) {
    const span = document.createElement('span')
    span.textContent = value ?? ''
    return span.innerHTML
}

const IMAGE_URL_ATTRIBUTES = ['src', 'poster', 'background', 'data-src', 'data-original', 'data-lazy-src']
const IMAGE_TAGS = 'img,source,video,audio,track,input'

function emailProxyUrl(value, emailId) {
    const original = String(value || '').trim()
    if (!original || /^(data:|blob:|cid:|#|\/)/i.test(original)) return value
    try {
        const url = new URL(original.startsWith('//') ? `https:${original}` : original)
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return value
        const sourceUrl = original.startsWith('//') ? `https:${original}` : original
        return '/proxy?' + new URLSearchParams({ url: sourceUrl, emailId: String(emailId) })
    } catch {
        return value
    }
}

// 与后端预览保持一致，内联样式优先于 HTML 尺寸属性。
function imageDimension(image, name) {
    const value = (image.style.getPropertyValue(name) || image.getAttribute(name) || '')
        .replace(/\s*!important$/i, '')
        .trim()
    if (/^(?:0+(?:\.0+)?|\.0+)(?:px|%)?$/i.test(value)) {
        return 0
    }
    if (/^0*1(?:\.0+)?(?:px)?$/i.test(value)) {
        return 1
    }
}

function isExternalImageUrl(value) {
    const url = String(value || '').trim()
    if (/^https?:\/\//i.test(url) || url.startsWith('//')) return true
    try {
        const resolved = new URL(url, window.location.origin)
        return resolved.pathname === '/proxy' && resolved.searchParams.has('url')
    } catch {
        return false
    }
}

function hasExternalImageSource(element) {
    if (IMAGE_URL_ATTRIBUTES.some(attribute => isExternalImageUrl(element.getAttribute(attribute)))) {
        return true
    }
    return String(element.getAttribute('srcset') || '').split(',').some(candidate => {
        const url = candidate.trim().split(/\s+/, 1)[0]
        return isExternalImageUrl(url)
    })
}

function rewriteEmailImageSrcset(value, emailId) {
    return String(value || '').split(',').map(candidate => {
        const parts = candidate.trim().split(/\s+/)
        if (parts[0]) parts[0] = emailProxyUrl(parts[0], emailId)
        return parts.join(' ')
    }).join(', ')
}

function rewriteEmailImageCss(css, emailId) {
    return String(css || '').replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (match, quote, value) => {
        const rewritten = emailProxyUrl(value, emailId)
        return rewritten === value ? match : `url(${quote}${rewritten}${quote})`
    })
}

export function proxyEmailImages(html, emailId) {
    if (!html || !emailId) return html
    const document = new DOMParser().parseFromString(String(html), 'text/html')
    document.querySelectorAll('img').forEach(image => {
        const width = imageDimension(image, 'width')
        const height = imageDimension(image, 'height')
        if (width !== 0 && height !== 0 && !(width === 1 && height === 1)) {
            return
        }

        const picture = image.parentElement?.localName === 'picture' ? image.parentElement : null
        const hasExternalSource = hasExternalImageSource(image)
            || (picture && Array.from(picture.querySelectorAll('source')).some(hasExternalImageSource))
        if (hasExternalSource) {
            (picture || image).remove()
        }
    })

    document.querySelectorAll(IMAGE_TAGS).forEach(element => {
        for (const attribute of IMAGE_URL_ATTRIBUTES) {
            if (element.hasAttribute(attribute)) {
                element.setAttribute(attribute, emailProxyUrl(element.getAttribute(attribute), emailId))
            }
        }
        if (element.hasAttribute('srcset')) {
            element.setAttribute('srcset', rewriteEmailImageSrcset(element.getAttribute('srcset'), emailId))
        }
    })
    document.querySelectorAll('[background]').forEach(element => {
        element.setAttribute('background', emailProxyUrl(element.getAttribute('background'), emailId))
    })
    document.querySelectorAll('[style]').forEach(element => {
        element.setAttribute('style', rewriteEmailImageCss(element.getAttribute('style'), emailId))
    })
    document.querySelectorAll('style').forEach(element => {
        element.textContent = rewriteEmailImageCss(element.textContent, emailId)
    })
    return document.documentElement.outerHTML
}
