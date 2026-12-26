/* Small, dependency-free QR encoder for byte-mode URLs (error correction L). */
(function attachPalLogQrCode(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.PalLogQrCode = api;
})(typeof globalThis === 'undefined' ? this : globalThis, function createQrEncoder() {
  'use strict';

  const SPECS = [
    null,
    { data: 19, blocks: 1, ecc: 7, align: [] },
    { data: 34, blocks: 1, ecc: 10, align: [6, 18] },
    { data: 55, blocks: 1, ecc: 15, align: [6, 22] },
    { data: 80, blocks: 1, ecc: 20, align: [6, 26] },
    { data: 108, blocks: 1, ecc: 26, align: [6, 30] },
    { data: 136, blocks: 2, ecc: 18, align: [6, 34] },
    { data: 156, blocks: 2, ecc: 20, align: [6, 22, 38] },
    { data: 194, blocks: 2, ecc: 24, align: [6, 24, 42] }
  ];

  function appendBits(target, value, length) {
    for (let bit = length - 1; bit >= 0; bit -= 1) target.push((value >>> bit) & 1);
  }

  function gfMultiply(left, right) {
    let result = 0;
    for (let bit = 7; bit >= 0; bit -= 1) {
      result = (result << 1) ^ ((result >>> 7) * 0x11d);
      result ^= ((right >>> bit) & 1) * left;
    }
    return result;
  }

  function reedSolomon(data, degree) {
    let generator = [1];
    let root = 1;
    for (let index = 0; index < degree; index += 1) {
      const next = new Array(generator.length + 1).fill(0);
      for (let offset = 0; offset < generator.length; offset += 1) {
        next[offset] ^= generator[offset];
        next[offset + 1] ^= gfMultiply(generator[offset], root);
      }
      generator = next;
      root = gfMultiply(root, 2);
    }
    const remainder = new Array(degree).fill(0);
    for (const byte of data) {
      const factor = byte ^ remainder[0];
      remainder.shift();
      remainder.push(0);
      for (let index = 0; index < degree; index += 1) {
        remainder[index] ^= gfMultiply(generator[index + 1], factor);
      }
    }
    return remainder;
  }

  function codewordsFor(bytes, version, spec) {
    const bits = [];
    appendBits(bits, 0b0100, 4);
    appendBits(bits, bytes.length, 8);
    for (const byte of bytes) appendBits(bits, byte, 8);

    const capacity = spec.data * 8;
    for (let count = Math.min(4, capacity - bits.length); count > 0; count -= 1) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const data = [];
    for (let index = 0; index < bits.length; index += 8) {
      let value = 0;
      for (let bit = 0; bit < 8; bit += 1) value = (value << 1) | bits[index + bit];
      data.push(value);
    }
    for (let pad = 0; data.length < spec.data; pad += 1) data.push(pad % 2 === 0 ? 0xec : 0x11);

    const blockLength = spec.data / spec.blocks;
    if (!Number.isInteger(blockLength)) throw new Error('Unsupported QR block layout.');
    const dataBlocks = [];
    const errorBlocks = [];
    for (let block = 0; block < spec.blocks; block += 1) {
      const blockData = data.slice(block * blockLength, (block + 1) * blockLength);
      dataBlocks.push(blockData);
      errorBlocks.push(reedSolomon(blockData, spec.ecc));
    }

    const result = [];
    for (let index = 0; index < blockLength; index += 1) {
      for (const block of dataBlocks) result.push(block[index]);
    }
    for (let index = 0; index < spec.ecc; index += 1) {
      for (const block of errorBlocks) result.push(block[index]);
    }
    return result;
  }

  function setFunction(matrix, functionMap, x, y, dark) {
    matrix[y][x] = dark;
    functionMap[y][x] = true;
  }

  function drawFinder(matrix, functionMap, centerX, centerY) {
    for (let dy = -4; dy <= 4; dy += 1) {
      for (let dx = -4; dx <= 4; dx += 1) {
        const x = centerX + dx;
        const y = centerY + dy;
        if (x < 0 || y < 0 || x >= matrix.length || y >= matrix.length) continue;
        const distance = Math.max(Math.abs(dx), Math.abs(dy));
        setFunction(matrix, functionMap, x, y, distance === 3 || distance <= 1);
      }
    }
  }

  function drawAlignment(matrix, functionMap, centerX, centerY) {
    for (let dy = -2; dy <= 2; dy += 1) {
      for (let dx = -2; dx <= 2; dx += 1) {
        const distance = Math.max(Math.abs(dx), Math.abs(dy));
        setFunction(matrix, functionMap, centerX + dx, centerY + dy, distance !== 1);
      }
    }
  }

  function drawFunctionPatterns(matrix, functionMap, version, spec) {
    const size = matrix.length;
    drawFinder(matrix, functionMap, 3, 3);
    drawFinder(matrix, functionMap, size - 4, 3);
    drawFinder(matrix, functionMap, 3, size - 4);

    for (let index = 8; index < size - 8; index += 1) {
      setFunction(matrix, functionMap, 6, index, index % 2 === 0);
      setFunction(matrix, functionMap, index, 6, index % 2 === 0);
    }

    for (const centerY of spec.align) {
      for (const centerX of spec.align) {
        const overlapsFinder = (centerX === 6 && centerY === 6)
          || (centerX === 6 && centerY === size - 7)
          || (centerX === size - 7 && centerY === 6);
        if (!overlapsFinder) drawAlignment(matrix, functionMap, centerX, centerY);
      }
    }

    drawFormatBits(matrix, functionMap, 0);
    if (version >= 7) drawVersionBits(matrix, functionMap, version);
  }

  function drawFormatBits(matrix, functionMap, mask) {
    const size = matrix.length;
    const data = (0b01 << 3) | mask;
    let remainder = data;
    for (let index = 0; index < 10; index += 1) {
      remainder = (remainder << 1) ^ ((remainder >>> 9) * 0x537);
    }
    const bits = ((data << 10) | remainder) ^ 0x5412;
    const at = (x, y, bit) => setFunction(matrix, functionMap, x, y, ((bits >>> bit) & 1) !== 0);
    for (let bit = 0; bit <= 5; bit += 1) at(8, bit, bit);
    at(8, 7, 6);
    at(8, 8, 7);
    at(7, 8, 8);
    for (let bit = 9; bit < 15; bit += 1) at(14 - bit, 8, bit);
    for (let bit = 0; bit < 8; bit += 1) at(size - 1 - bit, 8, bit);
    for (let bit = 8; bit < 15; bit += 1) at(8, size - 15 + bit, bit);
    setFunction(matrix, functionMap, 8, size - 8, true);
  }

  function drawVersionBits(matrix, functionMap, version) {
    let remainder = version;
    for (let index = 0; index < 12; index += 1) {
      remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1f25);
    }
    const bits = (version << 12) | remainder;
    const size = matrix.length;
    for (let index = 0; index < 18; index += 1) {
      const dark = ((bits >>> index) & 1) !== 0;
      const a = size - 11 + (index % 3);
      const b = Math.floor(index / 3);
      setFunction(matrix, functionMap, a, b, dark);
      setFunction(matrix, functionMap, b, a, dark);
    }
  }

  function placeData(matrix, functionMap, codewords) {
    const size = matrix.length;
    let bitIndex = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vertical = 0; vertical < size; vertical += 1) {
        const y = ((right + 1) & 2) === 0 ? size - 1 - vertical : vertical;
        for (let offset = 0; offset < 2; offset += 1) {
          const x = right - offset;
          if (functionMap[y][x]) continue;
          const byte = codewords[bitIndex >>> 3] || 0;
          matrix[y][x] = ((byte >>> (7 - (bitIndex & 7))) & 1) !== 0;
          bitIndex += 1;
        }
      }
    }
  }

  function maskApplies(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
      case 5: return (x * y) % 2 + (x * y) % 3 === 0;
      case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
      case 7: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
      default: throw new Error('Invalid QR mask.');
    }
  }

  function penalty(matrix) {
    const size = matrix.length;
    let score = 0;
    const lines = [];
    for (let y = 0; y < size; y += 1) lines.push(matrix[y]);
    for (let x = 0; x < size; x += 1) lines.push(matrix.map((row) => row[x]));
    for (const line of lines) {
      let color = line[0];
      let run = 1;
      for (let index = 1; index < size; index += 1) {
        if (line[index] === color) {
          run += 1;
          if (run === 5) score += 3;
          else if (run > 5) score += 1;
        } else {
          color = line[index];
          run = 1;
        }
      }
      const padded = [false, false, false, false, ...line, false, false, false, false]
        .map((dark) => dark ? '1' : '0').join('');
      for (let index = 0; index <= padded.length - 11; index += 1) {
        const pattern = padded.slice(index, index + 11);
        if (pattern === '00001011101' || pattern === '10111010000') score += 40;
      }
    }
    for (let y = 0; y < size - 1; y += 1) {
      for (let x = 0; x < size - 1; x += 1) {
        const color = matrix[y][x];
        if (matrix[y][x + 1] === color && matrix[y + 1][x] === color && matrix[y + 1][x + 1] === color) score += 3;
      }
    }
    const darkCount = matrix.reduce((sum, row) => sum + row.filter(Boolean).length, 0);
    score += Math.floor(Math.abs(darkCount * 20 / (size * size) - 10)) * 10;
    return score;
  }

  function encode(text) {
    if (typeof text !== 'string' || text.length === 0) throw new Error('QR content must be a non-empty string.');
    const bytes = Array.from(new TextEncoder().encode(text));
    const version = SPECS.findIndex((spec, index) => index > 0 && spec && bytes.length <= 255
      && 4 + 8 + bytes.length * 8 <= spec.data * 8);
    if (version < 1) throw new Error('QR content is too long.');
    const spec = SPECS[version];
    const codewords = codewordsFor(bytes, version, spec);
    const size = 17 + version * 4;
    const matrix = Array.from({ length: size }, () => Array(size).fill(false));
    const functionMap = Array.from({ length: size }, () => Array(size).fill(false));
    drawFunctionPatterns(matrix, functionMap, version, spec);
    placeData(matrix, functionMap, codewords);

    let best = null;
    let bestScore = Infinity;
    for (let mask = 0; mask < 8; mask += 1) {
      const candidate = matrix.map((row) => row.slice());
      for (let y = 0; y < size; y += 1) {
        for (let x = 0; x < size; x += 1) {
          if (!functionMap[y][x] && maskApplies(mask, x, y)) candidate[y][x] = !candidate[y][x];
        }
      }
      drawFormatBits(candidate, functionMap, mask);
      const score = penalty(candidate);
      if (score < bestScore) {
        best = candidate;
        bestScore = score;
      }
    }
    return { version, modules: best };
  }

  function toSvg(text) {
    const { modules } = encode(text);
    const quietZone = 4;
    const size = modules.length + quietZone * 2;
    const cells = [];
    for (let y = 0; y < modules.length; y += 1) {
      for (let x = 0; x < modules.length; x += 1) {
        if (modules[y][x]) cells.push(`M${x + quietZone},${y + quietZone}h1v1h-1z`);
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" role="img" aria-label="店舗打刻QRコード" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${cells.join('')}" fill="#172016"/></svg>`;
  }

  return { encode, toSvg };
});
