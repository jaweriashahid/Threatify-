# Offline text reader data

`eng.traineddata` is the English model from
[tesseract-ocr/tessdata_fast](https://github.com/tesseract-ocr/tessdata_fast)
(4.1 MB, LSTM "fast" variant). It is licensed under the Apache License 2.0
(<https://www.apache.org/licenses/LICENSE-2.0>), copyright Google and the
Tesseract contributors.

THREATIFY loads it from this folder with tesseract.js (`langPath`,
`gzip: false`, `cacheMethod: "none"`), so the screenshot check reads text
without downloading anything. It is only used when Gemini is not available.
