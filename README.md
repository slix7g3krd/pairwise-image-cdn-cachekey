# pairwise-image-cdn-cachekey

## 领域

应用开发

## 主题

图片裁剪参数与缓存键

## 说明

缓存键按参数规范化、升级按版本参数、请求按等价合并。

## 目录

- `fullstack/__init__.py`
- `fullstack/cdncache.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_cdncache.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
