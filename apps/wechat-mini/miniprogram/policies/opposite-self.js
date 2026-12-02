const version = "opposite-self-consent-v1";
const text = "用途=为本人的单人成年照片创作异性版形象，可选择发型和衣橱服装;范围=允许调整性别呈现、头发和衣着，保留本人辨识特征、年龄、体型、姿态与背景，不包含公开分享，也不推断真实性别身份;标识=保留AI生成标识，不代表真实容貌;撤回=可单独撤回本原照的异性形象授权，停止后续创作与相关结果下载，原年龄照片与普通换装授权另行管理";
const hairstyleIds = Object.freeze(["natural-short-v1", "side-part-v1", "bob-v1", "shoulder-v1", "long-straight-v1", "soft-waves-v1"]);
function parse(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== 3 ||
      !["sourceGender", "targetGender", "hairstyleId"].every(key => Object.prototype.hasOwnProperty.call(value, key)) ||
      !["male", "female"].includes(value.sourceGender) || value.targetGender !== (value.sourceGender === "male" ? "female" : "male") || !hairstyleIds.includes(value.hairstyleId)) throw new Error("PHOTO_OPPOSITE_INVALID");
  return { sourceGender: value.sourceGender, targetGender: value.targetGender, hairstyleId: value.hairstyleId };
}
module.exports = { version, text, hairstyleIds, parse };
