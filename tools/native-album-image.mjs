import { crc32, deflateSync } from 'node:zlib';

// Fixed synthetic transport raster, byte-compatible with the original fixture.
// Native CRC avoids a JavaScript bit loop over every compressed image byte.
export function createNativeAlbumImage(age, width=512, height=512) {
  if(!Number.isInteger(age)||age<0||age>100||width!==512||height!==512)throw Error('NATIVE_IMAGE_SCOPE_INVALID');
  function chunk(type,data) {
    const body=Buffer.concat([Buffer.from(type),data]);
    const length=Buffer.alloc(4),checksum=Buffer.alloc(4);
    length.writeUInt32BE(data.length);checksum.writeUInt32BE(crc32(body));
    return Buffer.concat([length,body,checksum]);
  }
  const header=Buffer.alloc(13);header.writeUInt32BE(width);header.writeUInt32BE(height,4);header[8]=8;header[9]=2;
  const stride=width*3+1,pixels=Buffer.alloc(stride*height);
  for(let y=0;y<height;y++)for(let x=0;x<width;x++) {
    const p=y*stride+1+x*3;pixels[p]=age*11%256;pixels[p+1]=x%256;pixels[p+2]=y%256;
  }
  return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]),chunk('IHDR',header),chunk('IDAT',deflateSync(pixels)),chunk('IEND',Buffer.alloc(0))]);
}
